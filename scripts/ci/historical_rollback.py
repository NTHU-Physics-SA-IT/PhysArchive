"""Review the exact captured release pair offline. Never adapt it to an original archive."""

from __future__ import annotations

import os
import re
import stat
import tempfile
from dataclasses import dataclass
from pathlib import Path

from deployment_evidence import MIB, Identity, digest, document, match, read_bundle, require, source_tree
from deployment_reconstruction import (
    CAPTURE, CURRENT, HOST_PIN, HOST_ROOT, PREVIOUS, RECOVERY_PIN, verify_reconstruction,
)
from deployment_review import CONTEXT, NO_AUTHORITY, Policy, ReviewIndex, ReviewedEvidence, read_input
from deployment_vault import encode
from verify_deployment_evidence import verify_run_projection

# The target of this exercise is derived only from the fixed historical capture.
# This allowlist has no authority over a live target or current GitHub run.
TARGET = Identity(PREVIOUS, 35446646324, 1)
ACTIVE = Identity(CURRENT, 35482683696, 1)
FIXED = {
    "kind": "reconstructed-pair-v1",
    "source_sha": TARGET.sha, "run_id": TARGET.run, "attempt": TARGET.attempt,
    "current_at_capture": ACTIVE.sha, "current_run_id": ACTIVE.run, "current_attempt": ACTIVE.attempt,
    "host_snapshot_sha256": HOST_PIN, "recovery_sha256": RECOVERY_PIN,
    "original_archive_verified": False, "original_ci_artifacts_available": False,
}
PINS = {"ci_sha256", "ledger_sha256", "current_receipt_sha256", "previous_receipt_sha256",
        "current_candidate_sha256", "previous_candidate_sha256"}


@dataclass(frozen=True)
class HistoricalPair:
    identity: Identity
    record: bytes


class HistoricalPolicy(Policy):
    """Use a separately pinned policy. A review never crosses collection boundaries."""

    context = {**CONTEXT, "scope": "historical-rehearsal"}

    @staticmethod
    def describe(binding: ReviewedEvidence | None) -> dict:
        require(isinstance(binding, HistoricalPair) and binding.identity == TARGET,
                "Expected the reconstructed pair.")
        subject = document(binding.record)
        HistoricalPolicy.validate(subject)
        return subject

    @staticmethod
    def validate(subject: dict) -> Identity:
        require(type(subject) is dict and set(subject) == FIXED.keys() | PINS | {"database_revision"},
                "Unexpected historical subject fields.")
        match(subject, FIXED, "historical snapshot identity")
        require(all(type(subject[k]) is str and re.fullmatch("[a-f0-9]{64}", subject[k]) for k in PINS)
                and type(subject["database_revision"]) is str
                and re.fullmatch("[a-f0-9]{12}", subject["database_revision"]),
                "Invalid historical digest or revision.")
        return TARGET


def _check_observations(raw: bytes, pin: str) -> None:
    require(digest(raw) == pin, "Historical CI observation pin mismatch.")
    evidence = document(raw)
    releases = evidence.get("releases")
    require(encode(evidence) == raw and type(releases) is dict and set(releases) == set(CAPTURE),
            "Expected both historical observations.")
    match(evidence, {"schema_version": 1, "kind": "historical-ci-observation", "releases": releases},
          "historical observation", exact=True)
    for identity in (ACTIVE, TARGET):
        entry = releases[identity.sha]
        require(type(entry) is dict and set(entry) == {"ci", "workflow"}
                and all(type(v) is dict for v in entry.values()), "Invalid historical observation.")
        verify_run_projection(entry["ci"], entry["workflow"], identity, source_tree(identity.sha))


def load_pair(directory: Path, identity: Identity, pin: str) -> HistoricalPair:
    require(identity == TARGET, "Expected the previous release at capture.")
    names = {"recovery.zip": RECOVERY_PIN, "snapshot.zip": HOST_PIN, "historical-ci.json": pin}
    require(not directory.is_symlink() and set(os.listdir(directory)) == set(names),
            "Expected only the three historical inputs.")
    blobs = {}
    for name, expected in names.items():
        path = directory / name
        info = path.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "Invalid historical file.")
        raw = read_input(path, 65536 if name.endswith(".json") else 4 * MIB)
        require(digest(raw) == expected, "Historical file digest mismatch.")
        blobs[name] = raw
    _check_observations(blobs["historical-ci.json"], pin)
    with tempfile.TemporaryDirectory(prefix="historical-pair-") as tmp:
        # The existing reconstruction verifier takes paths. Only reopen verified private copies.
        bundle, snapshot = Path(tmp) / "recovery.zip", Path(tmp) / "snapshot.zip"
        bundle.write_bytes(blobs[bundle.name])
        snapshot.write_bytes(blobs[snapshot.name])
        host = read_bundle(snapshot, HOST_PIN, snapshot=True)
        ledger = host[HOST_ROOT + "active.json"]
        revision = document(ledger)["database_revision"]
        subject = {**FIXED, "ci_sha256": pin, "ledger_sha256": digest(ledger),
                   "database_revision": revision}
        for source in (ACTIVE, TARGET):
            report = verify_reconstruction(bundle, snapshot, source)
            role, activation, attempt = CAPTURE[source.sha]
            match(report, {
                "status": "verified-for-review-only", "role_at_capture": role,
                "bundle_sha256": RECOVERY_PIN, "host_snapshot_sha256": HOST_PIN,
                "activation_run_id": activation, "activation_run_attempt": attempt,
                "database_revision_at_capture": revision, "original_archive_verified": False,
                "original_ci_artifacts_available": False,
            }, "review-only capture")
            receipt = host[HOST_ROOT + f"receipts/activation-{activation}.json"]
            subject[role + "_receipt_sha256"] = digest(receipt)
            subject[role + "_candidate_sha256"] = report["candidate_receipt_sha256"]
    HistoricalPolicy.validate(subject)
    return HistoricalPair(identity, encode(subject))


def project(index: ReviewIndex, head: str, directory: Path, identity: Identity) -> dict:
    require(type(index.policy) is HistoricalPolicy and identity == TARGET,
            "A historical rehearsal requires its own policy and previous release.")
    approved = index.approved(head, identity)
    binding = load_pair(directory, identity, approved["ci_sha256"])
    # Re-check the live local history and expiry after all subprocesses, before returning a projection.
    with index.lease(head, binding):
        return {
            **NO_AUTHORITY, "status": "offline-snapshot-match-only", "rollback_performed": False,
            "live_preflight_performed": False, "projected_active_sha": TARGET.sha,
            "projected_previous_sha": ACTIVE.sha, "database_revision_at_capture": approved["database_revision"],
        }
