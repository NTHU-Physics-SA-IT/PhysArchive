"""Offline S3 transport and Object Lock checks. Never use the operator's AWS profile."""
import base64
import hashlib
import json
from datetime import datetime, timedelta
from pathlib import Path
import subprocess
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ci"))
try:
    import deployment_s3 as s3
    from deployment_evidence import EvidenceError, Identity, digest
finally:
    sys.path.pop(0)

IDENTITY = Identity("a"*40, 123, 2)
ACCOUNT = "123456789012"
BUCKET = f"physarchive-evidence-{ACCOUNT}-ap-east-2"
OWNER = f"arn:aws:iam::{ACCOUNT}:role/PhysArchiveProdEvidence"
TEST_OWNER = f"arn:aws:iam::{ACCOUNT}:role/PhysArchiveEvidence"
TEST_BUCKET = f"physarchive-evidence-test-{ACCOUNT}-ap-east-2"
DATA = b"test object"
PIN = digest(DATA)
CHECKSUM = base64.b64encode(hashlib.sha256(DATA).digest()).decode()
KEY = f"evidence/v1/proof/{IDENTITY.sha}/123/2/proof.zip"


@pytest.fixture(autouse=True)
def fixed_clock(monkeypatch):
    class Clock(datetime):
        @classmethod
        def now(cls, tz):
            return cls(2026, 1, 2, tzinfo=tz)

    monkeypatch.setattr(s3, "datetime", Clock)


def set_destination(monkeypatch, bucket, owner):
    monkeypatch.setenv("PHYSARCHIVE_EVIDENCE_BUCKET", bucket)
    monkeypatch.setenv("PHYSARCHIVE_EVIDENCE_SOURCE_ROLE_ARN", owner+"SourceWriter")
    monkeypatch.setenv("PHYSARCHIVE_EVIDENCE_ROLE_ARN", owner+"Writer")
    monkeypatch.setenv("PHYSARCHIVE_EVIDENCE_VERIFIER_ROLE_ARN", owner+"Verifier")


@pytest.fixture()
def env(monkeypatch):
    set_destination(monkeypatch, BUCKET, OWNER)
    for name, value in {
        "GITHUB_REPOSITORY": "NTHU-Physics-SA-IT/PhysArchive",
        "GITHUB_REPOSITORY_ID": "1271339534", "GITHUB_REF": "refs/heads/main",
        "GITHUB_REF_PROTECTED": "true", "GITHUB_EVENT_NAME": "workflow_run",
        "AWS_PROFILE": "must-not-leak", "GITHUB_TOKEN": "must-not-leak",
        **{f"{prefix}_{name}": prefix for prefix in ("WRITER", "READER")
           for name in ("ACCESS_KEY_ID", "SECRET_ACCESS_KEY", "SESSION_TOKEN")},
    }.items():
        monkeypatch.setenv(name, value)


class SimulatedS3:
    def __init__(self):
        self.requests = []
        self.failure = b""
        self.bytes = DATA
        self.headers = {
            "VersionId": "abc", "ContentLength": len(DATA), "ChecksumSHA256": CHECKSUM,
            "ObjectLockMode": "COMPLIANCE", "ServerSideEncryption": "AES256", "ETag": '"etag"',
            "LastModified": "2026-01-01T01:02:03+00:00",
            "ObjectLockRetainUntilDate": "2028-01-01T01:02:03+00:00",
        }

    def __call__(self, args, **kw):
        assert args[:2] == ["aws", "s3api"]
        assert args[args.index("--region")+1] == "ap-east-2"
        assert args[args.index("--bucket")+1] == BUCKET
        assert args[args.index("--expected-bucket-owner")+1] == ACCOUNT
        assert args[args.index("--key")+1] == KEY
        assert "must-not-leak" not in str(kw["env"])
        op = args[2]
        self.requests.append(op)
        assert kw["env"]["AWS_ACCESS_KEY_ID"] == ("WRITER" if op == "put-object" else "READER")
        if op == "put-object":
            assert args[args.index("--if-none-match")+1] == "*"
            assert args[args.index("--checksum-sha256")+1] == CHECKSUM
            assert args[args.index("--server-side-encryption")+1] == "AES256"
            assert Path(args[args.index("--body")+1]).read_bytes() == DATA
            if self.failure:
                return subprocess.CompletedProcess(args, 254, b"", self.failure)
        else:
            assert args[args.index("--checksum-mode")+1] == "ENABLED"
            if op == "get-object":
                Path(args[-1]).write_bytes(self.bytes)
        return subprocess.CompletedProcess(args, 0, json.dumps(self.headers).encode(), b"")


@pytest.fixture()
def transport(env, tmp_path, monkeypatch):
    remote = SimulatedS3()
    monkeypatch.setattr(subprocess, "run", remote)
    local = tmp_path/"proof.zip"
    local.write_bytes(DATA)
    return s3.Store(IDENTITY), remote, local


@pytest.mark.parametrize("name,value", [
    ("GITHUB_REPOSITORY", "other/fork"), ("GITHUB_REPOSITORY_ID", "42"),
    ("GITHUB_REF", "refs/heads/untrusted"), ("GITHUB_REF_PROTECTED", "false"),
    ("GITHUB_EVENT_NAME", "pull_request"), ("PHYSARCHIVE_EVIDENCE_BUCKET", ""),
    ("PHYSARCHIVE_EVIDENCE_BUCKET", "s3://invalid/bucket"),
    ("PHYSARCHIVE_EVIDENCE_ROLE_ARN", OWNER+"Verifier"),
    ("PHYSARCHIVE_EVIDENCE_VERIFIER_ROLE_ARN", OWNER.replace(ACCOUNT, "999999999999")+"Verifier"),
    ("PHYSARCHIVE_EVIDENCE_SOURCE_ROLE_ARN", ""),
])
def test_context_requires_main_and_all_roles(env, monkeypatch, name, value):
    monkeypatch.setenv(name, value)
    with pytest.raises(EvidenceError):
        s3.destination()


@pytest.mark.parametrize("bucket,owner,other", [
    (TEST_BUCKET, TEST_OWNER, OWNER), (BUCKET, OWNER, TEST_OWNER),
])
@pytest.mark.parametrize("mixed", range(1, 8))
def test_every_cross_tier_role_combination_is_rejected(env, monkeypatch, bucket, owner, other, mixed):
    set_destination(monkeypatch, bucket, owner)
    assert s3.destination() == (bucket, ACCOUNT)
    for mask, prefix, role in [(1, "SOURCE_", "SourceWriter"), (2, "", "Writer"),
                               (4, "VERIFIER_", "Verifier")]:
        if mixed & mask:
            monkeypatch.setenv(f"PHYSARCHIVE_EVIDENCE_{prefix}ROLE_ARN", other+role)
    with pytest.raises(EvidenceError):
        s3.destination()


@pytest.mark.parametrize("event", ["workflow_run", "push"])
def test_missing_ref_protection_never_opens_destination(env, monkeypatch, event):
    monkeypatch.setenv("GITHUB_EVENT_NAME", event)
    monkeypatch.setenv("GITHUB_REF_PROTECTED", "True")
    assert s3.destination() == (BUCKET, ACCOUNT)
    monkeypatch.delenv("GITHUB_REF_PROTECTED")
    with pytest.raises(EvidenceError):
        s3.destination()


@pytest.mark.parametrize("test,mode,day", [
    (True, "GOVERNANCE", "2026-01-08"), (False, "COMPLIANCE", "2028-01-01"),
])
def test_object_lock_tolerates_only_whole_second_rounding(test, mode, day):
    headers = SimulatedS3().headers
    headers.update(ObjectLockMode=mode, ObjectLockRetainUntilDate=day+"T01:02:02.123Z")
    assert s3._locked(headers, PIN, 1024, test) == "abc"
    headers.update(ObjectLockRetainUntilDate=day+"T01:02:01.999Z")
    with pytest.raises(EvidenceError):
        s3._locked(headers, PIN, 1024, test)


@pytest.mark.parametrize("created,anniversary", [
    ("2027-01-01T00:00:00Z", "2029-01-01T00:00:00Z"),
    ("2026-03-01T00:00:00Z", "2028-03-01T00:00:00Z"),
    ("2028-02-29T12:30:00Z", "2030-03-01T12:30:00Z"),
    ("2028-03-01T00:30:00+08:00", "2030-03-01T16:30:00Z"),
])
def test_production_requires_two_calendar_years_across_leap_day(created, anniversary):
    headers = SimulatedS3().headers
    headers.update(LastModified=created, ObjectLockRetainUntilDate=anniversary)
    assert s3._locked(headers, PIN, 1024, False) == "abc"
    short = datetime.fromisoformat(created) + timedelta(days=730)
    headers.update(ObjectLockRetainUntilDate=short.isoformat())
    with pytest.raises(EvidenceError):
        s3._locked(headers, PIN, 1024, False)


@pytest.mark.parametrize("created", ["2026-01-01", "9999-12-31T01:02:03Z", None])
def test_bad_creation_time_is_rejected(created):
    headers = SimulatedS3().headers
    headers.update(LastModified=created)
    with pytest.raises(EvidenceError):
        s3._locked(headers, PIN, 1024, False)


@pytest.mark.parametrize("test,mode,deadline", [
    (True, "GOVERNANCE", "2023-01-08"), (False, "COMPLIANCE", "2025-01-01"),
])
def test_rejects_expired_objects_even_if_original_duration_sufficient(test, mode, deadline):
    headers = SimulatedS3().headers
    headers.update(ObjectLockMode=mode, LastModified="2023-01-01T00:00:00Z",
                   ObjectLockRetainUntilDate=deadline+"T00:00:00Z")
    with pytest.raises(EvidenceError):
        s3._locked(headers, PIN, 1024, test)


@pytest.mark.parametrize("retry", [False, True])
def test_conditional_put_and_distinct_locked_readback(transport, retry):
    store, remote, local = transport
    if retry:
        remote.failure = b"An error occurred (PreconditionFailed) when calling the PutObject operation"
    store.publish(local, PIN)
    assert remote.requests == ["put-object", "head-object", "get-object"]


@pytest.mark.parametrize("field, value", [
    ("ObjectLockMode", "GOVERNANCE"), ("ObjectLockRetainUntilDate", "2027-12-01T01:02:03Z"),
    ("VersionId", "null"), ("VersionId", ""), ("ChecksumSHA256", "wrong"),
    ("ContentLength", 20_000_000), ("ServerSideEncryption", "none"),
])
def test_readback_fails_closed(transport, field, value):
    store, remote, local = transport
    remote.headers[field] = value
    with pytest.raises(EvidenceError):
        store.publish(local, PIN)
    assert "get-object" not in remote.requests


def test_readback_must_match_bytes_even_on_collision(transport):
    store, remote, local = transport
    remote.failure = b"An error occurred (PreconditionFailed) when calling the PutObject operation"
    remote.bytes = b"other bytes"
    with pytest.raises(EvidenceError):
        store.publish(local, PIN)
    assert remote.requests.count("put-object") == 1


def test_non_conflict_error_does_not_grant_retry_authority(transport):
    store, remote, local = transport
    remote.failure = b"AccessDenied sensitive-diagnostic"
    with pytest.raises(EvidenceError) as exc:
        store.publish(local, PIN)
    assert "sensitive-diagnostic" not in str(exc.value)
    assert remote.requests == ["put-object"]


def test_changed_local_bytes_never_uploaded(transport):
    store, remote, local = transport
    local.write_bytes(b"changed")
    with pytest.raises(EvidenceError):
        store.publish(local, PIN)
    assert not remote.requests


@pytest.mark.parametrize("days,success", [(7, True), (6, False)])
def test_test_only_namespace_uses_seven_days_governance(env, tmp_path, monkeypatch, days, success):
    monkeypatch.setattr(sys.modules[__name__], "BUCKET", TEST_BUCKET)
    set_destination(monkeypatch, TEST_BUCKET, TEST_OWNER)
    remote = SimulatedS3()
    remote.headers.update(ObjectLockMode="GOVERNANCE",
                          ObjectLockRetainUntilDate=f"2026-01-0{days+1}T01:02:03+00:00")
    monkeypatch.setattr(subprocess, "run", remote)
    path = tmp_path/"proof.zip"
    path.write_bytes(DATA)
    store = s3.Store(IDENTITY)
    if success:
        store.publish(path, PIN)
        assert remote.requests == ["put-object", "head-object", "get-object"]
    else:
        with pytest.raises(EvidenceError):
            store.publish(path, PIN)


def test_put_only_source_identity_cannot_publish_proof_or_accept_collision(env, tmp_path, monkeypatch):
    monkeypatch.setenv("GITHUB_EVENT_NAME", "push")
    store = s3.Store(IDENTITY)
    assert store.reader is None
    remote = SimulatedS3()
    monkeypatch.setattr(subprocess, "run", remote)
    monkeypatch.setattr(sys.modules[__name__], "KEY",
                        f"evidence/v1/source/{IDENTITY.sha}/123/2/candidate.tar.gz")
    path = tmp_path/"candidate.tar.gz"
    path.write_bytes(DATA)
    store.publish(path, PIN)
    remote.failure = b"(PreconditionFailed)"
    with pytest.raises(EvidenceError):
        store.publish(path, PIN)
    proof = tmp_path/"proof.zip"
    proof.write_bytes(DATA)
    with pytest.raises(EvidenceError):
        store.publish(proof, PIN)
    assert remote.requests == ["put-object", "put-object"]
