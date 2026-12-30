"""Read one completed Main Full run. Emit a self-checked proof, never an approval."""

from __future__ import annotations

import io
import os
import re
import stat
import subprocess
import sys
import tempfile
import zipfile
from datetime import datetime
from pathlib import Path

if __name__ == "__main__" and sys.flags.isolated:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from build_deployment_evidence import build_proof
from classify_ci_mode import ClassificationFailure, GitHubActionsAPI
from deployment_evidence import (
    AUTHORITY, MIB, RECEIPT, EvidenceError, Identity, _git, checksums, digest, document, match, require,
)
from deployment_run_evidence import EXPECTED_REPOSITORY_ID, check_run, records
from deployment_git_snapshot import isolated_commit, pack_commit
from deployment_s3 import PACKAGE, Store
from verify_deployment_evidence import REPOSITORY, verify_original

PREPARE = "Prepare immutable production candidate"


def _timestamp(value: str) -> datetime:
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")


def _download(
    api: GitHubActionsAPI, artifact: dict, member: str, identity: Identity, started: datetime,
) -> bytes:
    """Bind GitHub's transport ZIP to this run and extract only a fixed, bounded member."""
    owner = artifact.get("workflow_run")
    require(isinstance(owner, dict), "Missing artifact run.")
    match(owner, {
        "id": identity.run, "head_sha": identity.sha, "head_branch": "main",
        "repository_id": EXPECTED_REPOSITORY_ID, "head_repository_id": EXPECTED_REPOSITORY_ID,
    }, "artifact run")
    if "run_attempt" in owner:
        match(owner, {"run_attempt": identity.attempt}, "artifact attempt")
    # The artifacts endpoint spans attempts. Old same-name image/receipt data
    # must not be silently recycled after a newer run starts.
    require(artifact.get("expired") is False and _timestamp(artifact["created_at"]) >= started,
            "Artifact expired or from a previous attempt.")
    size = artifact.get("size_in_bytes")
    limit = 2 * MIB
    require(type(size) is int and 0 < size <= limit + MIB, "Invalid artifact size.")
    expected = artifact.get("digest")
    require(isinstance(expected, str) and re.fullmatch("sha256:[0-9a-f]{64}", expected),
            "Missing artifact digest.")
    data = api.artifact_archive(artifact["id"], max_bytes=size)
    require(len(data) == size and "sha256:" + digest(data) == expected, "Artifact mismatch.")
    return single_member(data, member, limit)


def single_member(data: bytes, member: str, limit: int) -> bytes:
    """Read the expected single Artifact member without extracting paths."""
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        infos = archive.infolist()
        require(len(infos) == 1, "Expected one artifact member.")
        item = infos[0]
        require(
            item.orig_filename == item.filename == member
            and 0 < item.file_size <= limit and not item.flag_bits & 1
            and stat.S_IFMT(item.external_attr >> 16) in (0, stat.S_IFREG)
            and item.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED),
            "Invalid artifact member.",
        )
        return archive.read(item)


def _source_run(api: GitHubActionsAPI, identity: Identity) -> dict:
    # Refuse to follow a newer attempt, even if it happens to use the same SHA.
    run = api.workflow_run(identity.run)
    check_run(run, identity)
    return run


def collect(api: GitHubActionsAPI, identity: Identity, output: Path, store: Store) -> str | None:
    """None is reserved for a positively identified skipped preparation."""
    run = _source_run(api, identity)
    jobs = api.run_attempt_jobs(identity.run, identity.attempt)
    preparation = [job for job in jobs if job.get("name") in (PREPARE, PREPARE + " / prepare")]
    require(len(preparation) == 1, "Missing or ambiguous candidate preparation.")
    if preparation[0].get("conclusion") == "skipped":
        match(preparation[0], {
            "status": "completed", "run_id": identity.run, "run_attempt": identity.attempt,
            "head_sha": identity.sha,
        }, "skipped preparation")
        return None

    _git("merge-base", "--is-ancestor", identity.sha, "HEAD")
    ci, workflow = records(run=run, jobs=jobs, identity=identity)
    started = _timestamp(run["run_started_at"])
    names = {
        f"production-image-authority-{identity.sha}": AUTHORITY,
        f"production-candidate-receipt-{identity.sha}": RECEIPT,
    }
    artifacts = api.run_artifacts(identity.run)
    selected = {}
    for name in names:
        matches = [item for item in artifacts if item.get("name") == name]
        require(len(matches) == 1, "Missing or ambiguous source artifact.")
        aid = matches[0].get("id")
        require(type(aid) is int and aid > 0 and aid not in selected, "Invalid artifact ID.")
        selected[aid] = matches[0]

    # No downloaded path is ever used as a filesystem path. Keep package
    # bytes outside the publication directory and let the private temp dir expire.
    with tempfile.TemporaryDirectory(dir=output.parent) as folder:
        directory = Path(folder)
        for artifact in selected.values():
            member = names[artifact["name"]]
            raw = _download(api, artifact, member, identity, started)
            with (directory / member).open("xb") as stream:
                stream.write(raw)
        package_pin = document((directory / RECEIPT).read_bytes())["package_sha256"]
        package = directory / PACKAGE
        store.download(package, package_pin)
        _source_run(api, identity)
        output.mkdir(mode=0o700)
        proof = output / "proof.zip"
        checksum = build_proof(directory=directory, destination=proof, identity=identity,
                               ci_evidence=ci, workflow_evidence=workflow)
        sidecar = output / "proof.zip.sha256"
        sidecar.write_bytes(checksums({proof.name: checksum}))
        pack = output / "commit.pack"
        pack.write_bytes(pack_commit(identity.sha))
        with isolated_commit(pack.read_bytes(), identity.sha) as git_root:
            verify_original(proof, checksum, package, identity, git_root=git_root)

        # Publish the inventory only after every member is verified in S3.
        # Neither a completed transfer nor the inventory grants approval.
        _source_run(api, identity)
        pins = {PACKAGE: package_pin, proof.name: checksum, sidecar.name: digest(sidecar.read_bytes()),
                pack.name: digest(pack.read_bytes())}
        for path in (proof, sidecar, pack):
            store.publish(path, pins[path.name])
        inventory = output / "SHA256SUMS"
        inventory.write_bytes(checksums(pins))
        store.publish(inventory, digest(inventory.read_bytes()))
    return checksum


def main() -> int:
    os.umask(0o077)
    try:
        require(os.environ["GITHUB_REPOSITORY"] == REPOSITORY
                and os.environ["GITHUB_EVENT_NAME"] == "workflow_run"
                and os.environ["GITHUB_REF"] == "refs/heads/main",
                "Unexpected archive workflow context.")
        identity = Identity(os.environ["SOURCE_SHA"], int(os.environ["SOURCE_RUN"]),
                            int(os.environ["SOURCE_ATTEMPT"]))
        api = GitHubActionsAPI(api_url="https://api.github.com", repository=REPOSITORY,
                               token=os.environ.pop("GITHUB_TOKEN"))
        checksum = collect(api, identity, Path(os.environ["RUNNER_TEMP"]) / "candidate-proof",
                           Store(identity))
        if checksum is None:
            print("Candidate preparation skipped. No proof issued.")
            return 0
        print(f"Verified proof.zip SHA-256 for transfer: {checksum}")
        return 0
    except (EvidenceError, ClassificationFailure) as exc:
        print(f"::error::Evidence collection stopped. {exc}", file=sys.stderr)
    except (KeyError, ValueError, TypeError, OSError, RuntimeError, EOFError,
            subprocess.SubprocessError, zipfile.BadZipFile):
        print("::error::Evidence collection stopped. Check the exact attempt and inputs.",
              file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
