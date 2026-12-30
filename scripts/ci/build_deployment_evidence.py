"""Build a deterministic v1 proof from a normalized, completed source run."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import tempfile
import zipfile
from pathlib import Path

from deployment_evidence import (
    AUTHORITY, MANIFEST, MIB, RECEIPT, RECEIPT_SUM, EvidenceError, Identity,
    candidate_manifest, checksums, digest, document, require, source_tree,
)
from deployment_source_archive import verify_source_archive
from verify_deployment_evidence import REPOSITORY, verify_original


def _input(path: Path) -> bytes:
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= 2 * MIB,
            "Invalid candidate input.")
    with path.open("rb") as stream:
        raw = stream.read(2 * MIB + 1)
    require(len(raw) == info.st_size, "Candidate input size changed.")
    return raw


def _encode(record: dict) -> bytes:
    raw = json.dumps(record, sort_keys=True, separators=(",", ":"), allow_nan=False)
    data = (raw + "\n").encode()
    require(len(data) <= 2 * MIB, "Evidence record too large.")
    return data


def _members(directory: Path, identity: Identity, archive: Path,
             ci_evidence: dict, workflow_evidence: dict) -> dict[str, bytes]:
    files = {name: _input(directory / name) for name in (AUTHORITY, RECEIPT)}
    receipt_digest = digest(files[RECEIPT])
    package_digest = document(files[RECEIPT])["package_sha256"]
    tree = source_tree(identity.sha)
    files.update(verify_source_archive(
        archive, package_digest, tree, identity.sha, checksums(tree.hashes)
    ))
    files[RECEIPT_SUM] = checksums({RECEIPT: receipt_digest})
    _, files[MANIFEST] = candidate_manifest(files, identity, tree.hashes)
    files["ci-evidence.json"] = _encode(ci_evidence)
    files["workflow-evidence.json"] = _encode(workflow_evidence)
    files["provenance.json"] = _encode({
        "schema_version": 1, "kind": "original", "repository": REPOSITORY,
        "source_sha": identity.sha, "tree_sha": tree.tree_sha,
        "source_ci_run_id": identity.run, "source_ci_run_attempt": identity.attempt,
        "image_authority_sha256": digest(files[AUTHORITY]),
        "candidate_receipt_sha256": receipt_digest,
        "release_manifest_sha256": digest(files[MANIFEST]),
        "source_archive_sha256": package_digest,
    })
    files["SHA256SUMS"] = checksums({name: digest(files[name]) for name in sorted(files)})
    return files


def build_proof(
    *, directory: Path, destination: Path, identity: Identity,
    ci_evidence: dict, workflow_evidence: dict,
) -> str:
    """Publish only after offline readback. The returned digest confers no trust or approval."""
    try:
        require(stat.S_ISDIR(directory.lstat().st_mode), "Invalid candidate directory.")
        require(stat.S_ISDIR(destination.parent.lstat().st_mode), "Invalid proof directory.")
        archive = directory / "candidate.tar.gz"
        files = _members(directory, identity, archive, ci_evidence, workflow_evidence)
        # Only the ten allowlisted members are written, in a fixed order with
        # constant timestamps. The original compressed package stays separate.
        with tempfile.NamedTemporaryFile(dir=destination.parent) as staged:
            with zipfile.ZipFile(staged, "w") as bundle:
                for name in sorted(files):
                    info = zipfile.ZipInfo(name)
                    info.create_system = 3
                    info.external_attr = (stat.S_IFREG | 0o600) << 16
                    bundle.writestr(info, files[name])
            staged.seek(0)
            checksum = digest(staged.read())
            verify_original(Path(staged.name), checksum, archive, identity)
            # Same-directory link is atomic and refuses an existing file or symlink.
            os.link(staged.name, destination)
            return checksum
    except EvidenceError:
        raise
    except FileExistsError:
        raise EvidenceError("Proof destination already exists.") from None
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError,
            RuntimeError, OverflowError, zipfile.BadZipFile, EOFError):
        raise EvidenceError("Cannot build proof from the supplied inputs.") from None
