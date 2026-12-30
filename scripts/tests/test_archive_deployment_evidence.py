"""Offline workflow boundary test with a real Git tree and simulated Actions responses."""

import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
from unittest.mock import patch
import zipfile

import pytest

HERE = Path(__file__).resolve().parent
CI = HERE.parent / "ci"
sys.path[:0] = [str(HERE), str(CI)]
try:
    import archive_deployment_evidence as archive
    import classify_ci_mode as api
    import deployment_evidence as ev
    import test_deployment_evidence as fixtures
    import verify_deployment_evidence as reader
finally:
    del sys.path[:2]

START = "2026-01-02T03:04:05Z"


@pytest.fixture(scope="module")
def sample():
    sha = ev._git("rev-parse", "HEAD").decode().strip()
    tree = ev.source_tree(sha)
    initial = ev._git("-c", "tar.umask=0022", "archive", "--format=tar", sha)
    package = fixtures.package(sha, tree, initial=initial)
    original = fixtures.original(sha, tree, package)
    return ev.Identity(sha, 123, 1), {
        ev.RECEIPT: original[ev.RECEIPT], ev.AUTHORITY: original[ev.AUTHORITY],
        "candidate.tar.gz": package,
    }


def transport(name, content, *, extra=False, link=False):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        item = zipfile.ZipInfo(name)
        if link:
            item.external_attr = (stat.S_IFLNK | 0o700) << 16
        z.writestr(item, content)
        if extra:
            z.writestr("unexpected", b"")
    return buf.getvalue()


class FakeAPI:
    def __init__(self, identity, data):
        self.sha = sha = identity.sha
        repo = {"id": 1271339534, "full_name": reader.REPOSITORY, "private": False}
        self.run = dict(id=123, run_attempt=1, head_sha=sha, event="push", head_branch="main",
                        status="completed", conclusion="success", run_started_at=START,
                        workflow_id=299724871, path=".github/workflows/main.yml",
                        repository=repo, head_repository=repo)
        self.jobs = [dict(id=n, name=name, run_id=123, run_attempt=1, head_sha=sha,
                          status="completed", conclusion="success")
                     for n, name in enumerate(sorted(reader.JOBS), 1)]
        self.contents, self.artifacts, self.reads = {}, [], []
        self.package = data["candidate.tar.gz"]
        self.published = {}
        for num, (name, member) in enumerate([
            (f"production-image-authority-{sha}", ev.AUTHORITY),
            (f"production-candidate-receipt-{sha}", ev.RECEIPT),
        ], 1):
            owner = dict(id=123, head_sha=sha, head_branch="main",
                         repository_id=1271339534, head_repository_id=1271339534)
            self.artifacts.append(dict(id=num, name=name, workflow_run=owner,
                                       created_at=START, expired=False))
            self.replace(num, transport(member, data[member]))

    # Separate simulated S3 path. Never fetch the package from an Actions artifact.
    def download(self, path, pin):
        ev.require(ev.digest(self.package) == pin, "Wrong package.")
        path.write_bytes(self.package)

    def publish(self, path, pin):
        assert pin == ev.digest(path.read_bytes())
        self.published[path.name] = pin

    def replace(self, num, content):
        self.contents[num] = content
        self.artifacts[num-1].update(size_in_bytes=len(content), digest="sha256:"+ev.digest(content))

    def workflow_run(self, run_id):
        assert run_id == 123
        return self.run

    def run_attempt_jobs(self, run_id, attempt):
        assert (run_id, attempt) == (123, 1)
        return self.jobs

    def run_artifacts(self, run_id):
        assert run_id == 123
        return self.artifacts

    def artifact_archive(self, aid, *, max_bytes):
        self.reads.append(aid)
        assert max_bytes == len(self.contents[aid])
        return self.contents[aid]


@pytest.fixture
def client(sample):
    return FakeAPI(*sample)


def test_automatic_attempt_offline_round_trip_and_private_cleanup(tmp_path, sample, client):
    identity, inputs = sample
    out = tmp_path / "candidate-proof"
    env = dict(GITHUB_REPOSITORY=reader.REPOSITORY, GITHUB_REF="refs/heads/main",
               GITHUB_EVENT_NAME="workflow_run", SOURCE_RUN="123", SOURCE_ATTEMPT="1",
               SOURCE_SHA=identity.sha, GITHUB_TOKEN="test-token", RUNNER_TEMP=str(tmp_path))
    old = os.umask(0o077)
    try:
        with patch.dict(os.environ, env), patch.object(
            archive, "GitHubActionsAPI", return_value=client
        ), patch.object(archive, "Store", return_value=client):
            assert archive.main() == 0
    finally:
        os.umask(old)
    assert set(tmp_path.iterdir()) == {out}
    assert {p.name for p in out.iterdir()} == {
        "proof.zip", "proof.zip.sha256", "commit.pack", "SHA256SUMS",
    }
    assert list(client.published) == ["proof.zip", "proof.zip.sha256", "commit.pack", "SHA256SUMS"]
    assert client.reads == [1, 2]
    assert (out/"SHA256SUMS").read_bytes() == ev.checksums({
        "candidate.tar.gz": ev.digest(inputs["candidate.tar.gz"]),
        **{k: v for k, v in client.published.items() if k != "SHA256SUMS"},
    })
    pin = ev.digest((out / "proof.zip").read_bytes())
    assert (out / "proof.zip.sha256").read_bytes() == (pin+"  proof.zip\n").encode()
    source = tmp_path / "candidate.tar.gz"
    source.write_bytes(inputs[source.name])
    result = reader.verify_original(out / "proof.zip", pin, source, identity)
    assert result["original_archive_verified"] is True
    assert result["candidate_receipt_sha256"] == ev.digest(inputs[ev.RECEIPT])
    assert len(ev.read_bundle(out / "proof.zip", pin)) == 10


def test_preflight_accepts_only_original_package(tmp_path, sample):
    identity, inputs = sample
    path = tmp_path / "candidate.tar.gz"
    path.write_bytes(inputs[path.name])
    pin = ev.digest(path.read_bytes())
    args = [sys.executable, "-I", "-B", str(CI/"deployment_source_archive.py"),
            str(path), pin, identity.sha]
    subprocess.run(args, check=True, capture_output=True)
    path.write_bytes(path.read_bytes()[:-1])
    assert subprocess.run(args, capture_output=True).returncode != 0


def test_explicit_skipped_preparation_is_noop(tmp_path, sample, client):
    job = next(j for j in client.jobs if j["name"] == archive.PREPARE + " / prepare")
    job.update(name=archive.PREPARE, conclusion="skipped")
    assert archive.collect(client, sample[0], tmp_path / "out", client) is None
    assert not client.reads and not list(tmp_path.iterdir())
    job.update(run_attempt=3)
    with pytest.raises(ev.EvidenceError):
        archive.collect(client, sample[0], tmp_path / "out", client)


def test_unavailable_private_source_never_falls_back_to_github(tmp_path, sample, client):
    with patch.object(client, "download", side_effect=ev.EvidenceError("not available")):
        with pytest.raises(ev.EvidenceError, match="not available"):
            archive.collect(client, sample[0], tmp_path / "out", client)
    assert client.reads == [1, 2]
    assert not client.published


@pytest.mark.parametrize("case", ["missing", "duplicate", "expired", "moved", "foreign", "bad-pin",
                                  "bad-size", "old", "renamed", "link", "extra", "broken-package",
                                  "different-attempt", "different-repository", "incomplete"])
def test_reject_invalid_source_or_transport(tmp_path, client, sample, case):
    artifact = client.artifacts[0]
    if case == "missing":
        client.artifacts.pop()
    elif case == "duplicate":
        client.artifacts.append(artifact.copy())
    elif case == "expired":
        artifact["expired"] = True
    elif case == "moved":
        artifact["workflow_run"]["head_sha"] = "0"*40
    elif case == "foreign":
        artifact["workflow_run"]["head_repository_id"] = 9
    elif case == "bad-pin":
        artifact["digest"] = "sha256:"+"0"*64
    elif case == "bad-size":
        artifact["size_in_bytes"] = 2**30
    elif case == "old":
        artifact["created_at"] = "2026-01-02T03:04:04Z"
    elif case in ("link", "extra", "renamed"):
        client.replace(1, transport("../wrong" if case == "renamed" else ev.AUTHORITY,
                                    sample[1][ev.AUTHORITY], link=case=="link", extra=case=="extra"))
    elif case == "broken-package":
        client.package = b"wrong"
    elif case == "different-attempt":
        client.run["run_attempt"] = 2
    elif case == "different-repository":
        client.run["repository"]["id"] = 42
    elif case == "incomplete":
        client.jobs.pop()
    with pytest.raises(ev.EvidenceError):
        archive.collect(client, sample[0], tmp_path / "out", client)
    assert not (tmp_path/"out/proof.zip").exists()
    assert not (tmp_path/"out/proof.zip.sha256").exists()


def test_transport_read_bound():
    fetch = api.GitHubActionsAPI(api_url="https://example.invalid", repository=reader.REPOSITORY,
                                token="test-only")
    with patch.object(api, "build_opener") as opener:
        opener.return_value.open.return_value = io.BytesIO(b"12345")
        with pytest.raises(api.ClassificationFailure):
            fetch.artifact_archive(10, max_bytes=4)
