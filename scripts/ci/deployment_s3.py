"""Write-once transport for a single protected Main Full attempt. No deployment authority."""
from __future__ import annotations

import base64
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

if __name__ == "__main__" and sys.flags.isolated:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from deployment_evidence import MIB, EvidenceError, Identity, digest, require
from deployment_git_snapshot import MAX_PACK_SIZE
from deployment_run_evidence import EXPECTED_REPOSITORY_ID
from deployment_source_archive import MAX_COMPRESSED
from verify_deployment_evidence import REPOSITORY

REGION = "ap-east-2"
PACKAGE = "candidate.tar.gz"
LIMITS = {PACKAGE: MAX_COMPRESSED, "proof.zip": 4 * MIB, "commit.pack": MAX_PACK_SIZE,
          "proof.zip.sha256": 512, "SHA256SUMS": 1024}


def destination() -> tuple[str, str]:
    """Reject missing and cross-account settings before requesting any identity."""
    env = os.environ
    require(env.get("GITHUB_REPOSITORY") == REPOSITORY
            and env.get("GITHUB_REPOSITORY_ID") == str(EXPECTED_REPOSITORY_ID)
            and env.get("GITHUB_REF") == "refs/heads/main"
            and env.get("GITHUB_REF_PROTECTED", "").lower() == "true"
            and env.get("GITHUB_EVENT_NAME") in ("workflow_run", "push"),
            "Expected the protected main repository.")
    bucket = env.get("PHYSARCHIVE_EVIDENCE_BUCKET", "")
    match = re.fullmatch(r"physarchive-evidence-(test-)?([0-9]{12})-ap-east-2", bucket)
    if not match:
        raise EvidenceError("Invalid evidence bucket.")
    account = match[2]
    role_prefix = "PhysArchiveEvidence" if match[1] else "PhysArchiveProdEvidence"
    for key, role in [("SOURCE_", "SourceWriter"), ("", "Writer"), ("VERIFIER_", "Verifier")]:
        require(env.get(f"PHYSARCHIVE_EVIDENCE_{key}ROLE_ARN") ==
                f"arn:aws:iam::{account}:role/{role_prefix}{role}",
                "Missing or inconsistent evidence roles.")
    return bucket, account


def _credentials(prefix: str) -> dict[str, str]:
    # Do not forward runner tokens, GITHUB_TOKEN, profiles or endpoint overrides.
    env = {"PATH": os.environ["PATH"], "AWS_EC2_METADATA_DISABLED": "true",
           "AWS_CONFIG_FILE": os.devnull, "AWS_SHARED_CREDENTIALS_FILE": os.devnull,
           "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS": "true"}
    for name in ("ACCESS_KEY_ID", "SECRET_ACCESS_KEY", "SESSION_TOKEN"):
        value = os.environ.pop(f"{prefix}_{name}", "")
        require(bool(value), "Missing temporary AWS session.")
        env["AWS_" + name] = value
    return env


def _checksum(pin: str) -> str:
    require(isinstance(pin, str) and bool(re.fullmatch("[0-9a-f]{64}", pin)),
            "Invalid object digest.")
    return base64.b64encode(bytes.fromhex(pin)).decode("ascii")


def _version(result: dict, pin: str) -> str:
    version = result.get("VersionId")
    require(isinstance(version, str) and version not in ("", "null")
            and result.get("ChecksumSHA256") == _checksum(pin)
            and result.get("ServerSideEncryption") == "AES256",
            "S3 checksum, encryption or version mismatch.")
    return version


def _minimum_retention(created: datetime, test: bool) -> datetime:
    # Evaluate the anniversary in UTC. A fixed 730 days can be a day short.
    created = created.astimezone(timezone.utc)
    if test:
        return created + timedelta(days=7)
    if (created.month, created.day) == (2, 29):
        # There is no Feb 29 two years later. Fail closed until March 1.
        created += timedelta(days=1)
    return created.replace(year=created.year + 2)


def _locked(result: dict, pin: str, limit: int, test: bool) -> str:
    version = _version(result, pin)
    try:
        created = datetime.fromisoformat(result["LastModified"])
        deadline = datetime.fromisoformat(result["ObjectLockRetainUntilDate"])
        if created.tzinfo is None or deadline.tzinfo is None:
            raise ValueError
        minimum = _minimum_retention(created, test)
    except (KeyError, ValueError, TypeError, OverflowError) as exc:
        raise EvidenceError("Invalid S3 retention timestamps.") from exc
    size = result.get("ContentLength")
    require(type(size) is int and 0 < size <= limit
            and result.get("ObjectLockMode") == ("GOVERNANCE" if test else "COMPLIANCE")
            and deadline > datetime.now(timezone.utc)
            # LastModified is HTTP-date (whole seconds), while retention
            # can have sub-second precision. Allow only transport rounding.
            and deadline >= minimum - timedelta(seconds=1),
            "S3 size or minimum retention not confirmed.")
    return version


class Store:
    """S3 operations limited to the approved prefix and fixed filenames."""

    def __init__(self, identity: Identity):
        self.bucket, self.owner = destination()
        self.test = self.bucket.startswith("physarchive-evidence-test-")
        self.path = f"{identity.sha}/{identity.run}/{identity.attempt}"
        source = os.environ["GITHUB_EVENT_NAME"] == "push"
        self.writer = _credentials("WRITER")
        self.reader = None if source else _credentials("READER")

    def _call(self, op: str, name: str, *args: str) -> dict | None:
        category = "source" if name == PACKAGE else "proof"
        key = f"evidence/v1/{category}/{self.path}/{name}"
        write = op == "put-object"
        env = self.writer if write else self.reader
        require(bool(env) and name in LIMITS and
                (not write or ((self.reader is None) == (name == PACKAGE))),
                "Invalid archival role or object.")
        result = subprocess.run(
            ["aws", "s3api", op, "--no-cli-pager", "--region", REGION, "--output", "json",
             "--bucket", self.bucket, "--expected-bucket-owner", self.owner, "--key", key, *args],
            env=env, capture_output=True, stdin=subprocess.DEVNULL, timeout=90,
        )
        if result.returncode:
            # A conflict is never success by itself. A proof retry has an
            # independent readback role. Source attempts have no read access.
            if write and self.reader and b"(PreconditionFailed)" in result.stderr:
                return None
            raise EvidenceError(f"S3 {op} failed. Check identity, retention and object state.")
        response = json.loads(result.stdout)
        require(isinstance(response, dict), "Malformed S3 response.")
        return response

    def download(self, path: Path, pin: str, expected_version: str | None = None) -> None:
        name = path.name
        require(not path.exists() and not path.is_symlink(), "Destination already exists.")
        _checksum(pin)
        head = self._call("head-object", name, "--checksum-mode", "ENABLED")
        version = _locked(head, pin, LIMITS[name], self.test)
        require(expected_version is None or expected_version == version, "Unexpected object version.")
        result = self._call("get-object", name, "--checksum-mode", "ENABLED",
                            "--if-match", head["ETag"], str(path))
        require(_locked(result, pin, LIMITS[name], self.test) == version
                and path.stat().st_size == result["ContentLength"] == head["ContentLength"]
                and digest(path.read_bytes()) == pin, "S3 version or readback mismatch.")

    def publish(self, path: Path, pin: str) -> None:
        info = path.lstat()
        require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= LIMITS.get(path.name, 0)
                and digest(path.read_bytes()) == pin, "Refusing changed local object.")
        result = self._call("put-object", path.name, "--if-none-match", "*",
                            "--checksum-algorithm", "SHA256", "--checksum-sha256", _checksum(pin),
                            "--server-side-encryption", "AES256", "--body", str(path))
        version = _version(result, pin) if result is not None else None
        if self.reader:
            with tempfile.TemporaryDirectory(dir=path.parent) as folder:
                self.download(Path(folder) / path.name, pin, version)
        else:
            require(version is not None, "Source version was not confirmed.")


def main() -> int:
    try:
        os.umask(0o077)
        _, owner = destination()
        if sys.argv[1:] == ["check"]:
            with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as result:
                result.write(f"owner={owner}\n")
            if os.environ["PHYSARCHIVE_EVIDENCE_BUCKET"].startswith("physarchive-evidence-test-"):
                print("Test archive only: 7-day GOVERNANCE. No deployment authority.")
        elif sys.argv[1:] == ["stage-source"] and os.environ["GITHUB_EVENT_NAME"] == "push":
            identity = Identity(os.environ["GITHUB_SHA"], int(os.environ["GITHUB_RUN_ID"]),
                                int(os.environ["GITHUB_RUN_ATTEMPT"]))
            source = Path(os.environ["RUNNER_TEMP"]) / "candidate-source" / PACKAGE
            Store(identity).publish(source, os.environ["PACKAGE_SHA256"])
        else:
            raise EvidenceError("Unexpected archival action.")
        return 0
    except (ValueError, TypeError, OSError, KeyError, subprocess.SubprocessError):
        print("::error::Private evidence preflight or staging failed. No SSH permitted.",
              file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
