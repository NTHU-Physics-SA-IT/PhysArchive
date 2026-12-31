"""Bind an offline copy of an original S3 set to the rollback artifact checks.

This reader cannot select a release, resolve live CI, issue approval, or dispatch
a rollback. The caller supplies the exact target and two previously recorded pins.
"""

from __future__ import annotations

import os
import re
import stat
import subprocess
import tempfile
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Mapping

from deployment_evidence import (
    AUTHORITY, CANDIDATE, RECEIPT, EvidenceError, Identity, checksums, digest, match, read_bundle,
    require,
)
from deployment_git_snapshot import isolated_commit
from deployment_s3 import LIMITS, PACKAGE
from validate_activation_authority import validate_activation_authority
from verify_deployment_evidence import verify_original


@dataclass(frozen=True)
class Binding:
    identity: Identity
    proof_sha256: str
    inventory_sha256: str
    manifest_sha256: str
    candidate_receipt_sha256: str
    tree_sha: str
    tracked_files: int
    image_digests: Mapping[str, str]
    release_metadata: Mapping[str, bytes] = field(repr=False)


def _read_set(directory: Path, proof_pin: str, inventory_pin: str) -> dict[str, bytes]:
    """Read each object once. Do not reopen caller paths after authenticating them."""
    data = {}
    root = os.open(directory, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
    try:
        require(set(os.listdir(root)) == set(LIMITS), "Expected the five archive objects.")
        for name, limit in LIMITS.items():
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
            with os.fdopen(os.open(name, flags, dir_fd=root), "rb") as stream:
                info = os.fstat(stream.fileno())
                require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                        and 0 < info.st_size <= limit, "Invalid archive file.")
                data[name] = stream.read(limit + 1)
                require(len(data[name]) == info.st_size, "Archive changed while reading.")
    finally:
        os.close(root)
    require(digest(data["proof.zip"]) == proof_pin
            and digest(data["SHA256SUMS"]) == inventory_pin, "Archive checkpoint mismatch.")
    require(data["proof.zip.sha256"] == checksums({"proof.zip": proof_pin}),
            "Proof sidecar mismatch.")
    # Same order as the publisher. Neither sidecar supplies a trust anchor.
    inventory = checksums({key: digest(data[key]) for key in
                           (PACKAGE, "proof.zip", "proof.zip.sha256", "commit.pack")})
    require(data["SHA256SUMS"] == inventory, "Archive inventory mismatch.")
    return data


def load_original(directory: Path, identity: Identity, *,
                  proof_sha256: str, inventory_sha256: str) -> Binding:
    """Compare the pinned Main Full proof with the normal rollback validator."""
    try:
        data = _read_set(directory, proof_sha256, inventory_sha256)
        with tempfile.TemporaryDirectory(prefix="rollback-proof-") as tmp:
            root = Path(tmp)
            proof = root / "proof.zip"
            package = root / PACKAGE
            proof.write_bytes(data[proof.name])
            package.write_bytes(data[package.name])
            with isolated_commit(data["commit.pack"], identity.sha) as bare:
                report = verify_original(proof, proof_sha256, package, identity, git_root=bare)
            members = read_bundle(proof, proof_sha256)
            # Original v1 proofs always have the pinned nginx digest. Never
            # fall back to a legacy Compose file or a reconstructed receipt.
            for name in (RECEIPT, AUTHORITY):
                (root / name).write_bytes(members[name])
            values = validate_activation_authority(
                root / RECEIPT, root / AUTHORITY, identity.sha, identity.run, identity.attempt,
            )
        match(values, {
            "release_sha": identity.sha, "source_ci_run_id": str(identity.run),
            "source_ci_run_attempt": str(identity.attempt),
            "release_manifest_sha256": report["manifest_sha256"],
            "candidate_receipt_sha256": report["candidate_receipt_sha256"],
        }, "rollback artifact binding")
        return Binding(
            identity, proof_sha256, inventory_sha256, report["manifest_sha256"],
            report["candidate_receipt_sha256"], report["tree_sha"], report["tracked_files"],
            MappingProxyType({k: values[k + "_digest"] for k in ("frontend", "backend", "nginx")}),
            MappingProxyType({k: members[k] for k in CANDIDATE - {AUTHORITY}}),
        )
    except EvidenceError:
        raise
    except (KeyError, ValueError, RuntimeError, OSError, EOFError, TypeError,
            subprocess.SubprocessError, zipfile.BadZipFile, zlib.error) as exc:
        raise EvidenceError("Cannot verify the original rollback evidence.") from exc


def check_previous(binding: Binding, ledger: dict) -> None:
    """A prepared candidate alone cannot establish the canonical previous release."""
    require(type(ledger) is dict, "Missing active ledger.")
    match(ledger, {"schema_version": 1, "previous_active_sha": binding.identity.sha},
          "canonical previous release")
    active, revision = ledger.get("active_sha"), ledger.get("database_revision")
    require(type(active) is str and re.fullmatch("[0-9a-f]{40}", active)
            and active != binding.identity.sha, "Invalid or identical active release.")
    require(type(revision) is str and re.fullmatch("[0-9a-f]{12}", revision),
            "Expected an exact database revision.")


def check_retained(binding: Binding, ledger: dict, marker: bytes, activation: dict) -> None:
    """Require evidence that the candidate was activated on the same database revision."""
    check_previous(binding, ledger)
    require(marker == (binding.manifest_sha256 + "\n").encode(), "Missing or wrong activation marker.")
    require(type(activation) is dict, "Missing activation receipt.")
    match(activation, {
        "schema_version": 1, "kind": "production-activation", "outcome": "active",
        "target_sha": binding.identity.sha, "resulting_active_sha": binding.identity.sha,
        "source_ci_run_id": binding.identity.run, "source_ci_run_attempt": binding.identity.attempt,
        "candidate_receipt_sha256": binding.candidate_receipt_sha256,
        "release_manifest_sha256": binding.manifest_sha256,
        "image_digests": dict(binding.image_digests),
        "database_revision_before": ledger["database_revision"],
        "database_revision_after": ledger["database_revision"], "migration_risk_class": 0,
        "health_outcome": "green", "critical_error_count": 0, "restart_stability": "stable",
    }, "previous activation receipt")


def check_preflight(binding: Binding, preflight: dict, *, ledger: dict | None = None) -> None:
    """Match rollback-production's host comparison and optionally bind the ledger snapshot."""
    require(type(preflight) is dict, "Missing rollback preflight.")
    match(preflight, {
        "schema_version": 1, "target_sha": binding.identity.sha, "outcome": "rollback-eligible",
        "manifest_sha256": binding.manifest_sha256,
        "candidate_receipt_sha256": binding.candidate_receipt_sha256,
    }, "rollback preflight")
    if ledger is not None:
        check_previous(binding, ledger)
        match(preflight, {"current_active_sha": ledger["active_sha"],
                          "database_revision": ledger["database_revision"]},
              "rollback preflight and ledger")
