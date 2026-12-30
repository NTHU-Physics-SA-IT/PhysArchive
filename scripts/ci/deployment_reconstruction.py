"""Verify the two phase-one reconstructions against the pinned capture, for review only."""

from pathlib import Path

from deployment_evidence import (
    AUTHORITY, CANDIDATE, MANIFEST, RECEIPT, Identity, digest, document,
    match, read_bundle, require, source_tree, verify_candidate,
)

# Local evidence identifiers only. These are never accepted as Main Full or authorization.
RECOVERY_PIN = "43f68433cfc5d38d6bf2a75cad6c9b6f877c35a66eae058656c4934242959ed7"
HOST_PIN = "7f1a7b504379e4f0f2792ed311f87ef2649a4fcd62fb8f051a54eb85259ac5ab"
CURRENT = "a67eccf55dd3b9fec5392972334d94312fd835f3"
PREVIOUS = "30b37e2ca2efd11e662c122b9c0cc888f5590596"
CAPTURE = {
    CURRENT: ("current", 37095395635, 1),
    PREVIOUS: ("previous", 35450514899, 2),
}
HOST_ROOT = "var/lib/pastexam-deployments/"
HOST_FILES = (CANDIDATE - {AUTHORITY}) | {".activated"}


def verify_reconstruction(bundle: Path, snapshot: Path, identity: Identity) -> dict:
    sha = identity.sha
    require(sha in CAPTURE, "Commit is outside the historical capture.")
    role, activation, attempt = CAPTURE[sha]
    recovery = read_bundle(bundle, RECOVERY_PIN)
    host = read_bundle(snapshot, HOST_PIN, snapshot=True)
    index = document(recovery["verification.json"])
    match(index, {
        "type": "historical_deployment_evidence", "phase": 1, "offline": True,
        "authorized_for_deployment": False, "original_github_actions_artifact": False,
        "current_at_capture": CURRENT, "previous_at_capture": PREVIOUS,
    }, "reconstruction index")
    require(index["inputs"]["host"]["sha256"] == HOST_PIN, "Wrong capture reference.")
    prefix = f"releases/{sha}/"
    match(index["releases"][sha], {
        "label": role, "ci_id": identity.run, "record": prefix + "recovery-record.json",
        "status": "offline-records-consistent-with-limitations",
    }, "historical entry", exact=True)
    record = document(recovery[prefix + "recovery-record.json"])
    files = {name: recovery[prefix + name] for name in HOST_FILES | {AUTHORITY}}
    host_prefix = f"opt/pastexam-releases/{sha}/"
    require(all(files[n] == host[host_prefix + n] for n in HOST_FILES),
            "Retained candidate bytes differ.")
    source = source_tree(sha)
    tree, tracked = source.tree_sha, source.hashes
    candidate = verify_candidate(files, identity, tracked)
    candidate_digest = digest(files[RECEIPT])
    manifest = digest(files[MANIFEST])
    require(files[".activated"] == f"{manifest}\n".encode(), "Wrong activation marker.")
    request_id = f"activation-{activation}"
    ledger_path = HOST_ROOT + "active.json"
    receipt_path = HOST_ROOT + f"receipts/{request_id}.json"
    request_path = HOST_ROOT + f"requests/{request_id}.json"
    engine_path = HOST_ROOT + f"requests/{request_id}.engine.json"
    paths = [ledger_path, receipt_path, request_path, engine_path]
    ledger, receipt, request, engine = (document(host[path]) for path in paths)
    match(record, {
        "record_type": "offline-reconstruction", "authorization": "none",
        "is_original_actions_artifact": False, "role_at_capture": role, "release_sha": sha,
        "git_tree": tree, "git_files_verified": len(tracked),
        "candidate_workflow": {"id": identity.run, "attempt": identity.attempt},
        "source_ci": {"id": identity.run, "attempt": identity.attempt},
        "activation_workflow": {"id": activation, "attempt": attempt},
        "images": candidate["image_digests"], "prepared_at": candidate["prepared_at"],
        "candidate_receipt_sha256": candidate_digest,
        "production_image_authority_sha256": digest(files[AUTHORITY]),
        "release_manifest_sha256": manifest, "release_files_sha256": candidate["release_files_sha256"],
        "original_files": {n: digest(files[n]) for n in HOST_FILES},
        "original_files_host_prefix": host_prefix,
        "host_snapshot_paths_and_sha256": {n: digest(host[n]) for n in paths},
        "recorded_database_revision": ledger["database_revision"],
        "migration_head": ledger["database_revision"],
    }, "reconstruction record")
    match(record["source_archive"], {
        "recorded_sha256": candidate["package_sha256"], "original_archive_available": False,
        "compressed_reproduction_matched": False, "stored_in_bundle": False,
    }, "historical package limitations")
    current_path = HOST_ROOT + f"receipts/activation-{CAPTURE[CURRENT][1]}.json"
    current = document(host[current_path])
    match(ledger, {
        "active_sha": CURRENT, "previous_active_sha": PREVIOUS,
        "receipt_sha256": digest(host[current_path]), "manifest_sha256": current["release_manifest_sha256"],
        "activation_request_id": current["request_id"],
    }, "captured ledger")
    match(current, {"target_sha": CURRENT, "previous_active_sha": PREVIOUS,
                    "resulting_active_sha": CURRENT}, "captured deployment order")
    common = {
        "target_sha": sha, "request_id": request_id, "previous_active_sha": record["preceding_active_sha"],
        "source_ci_run_id": identity.run, "source_ci_run_attempt": identity.attempt,
    }
    match(request, {
        **common, "operation": "activate", "state": "ACTIVE", "phase": "finalized",
        "failure": None, "workflow_run_id": activation, "workflow_run_attempt": attempt,
        "receipt_sha256": digest(host[receipt_path]),
    }, "captured request")
    match(receipt, {
        **common, "kind": "production-activation", "outcome": "active",
        "github_environment": "production", "resulting_active_sha": sha,
        "activation_workflow_run_id": activation, "activation_workflow_run_attempt": attempt,
        "candidate_receipt_sha256": candidate_digest, "release_manifest_sha256": manifest,
        "image_digests": candidate["image_digests"], "completed_at": record["deployed_at"],
        "database_revision_before": ledger["database_revision"],
        "database_revision_after": ledger["database_revision"], "migration_risk_class": 0,
        "health_outcome": "green", "critical_error_count": 0, "restart_stability": "stable",
    }, "captured activation")
    match(receipt, engine, "captured engine result")
    return {
        "status": "verified-for-review-only", "role_at_capture": role,
        "candidate_receipt_sha256": candidate_digest,
        "bundle_sha256": RECOVERY_PIN, "host_snapshot_sha256": HOST_PIN,
        "activation_run_id": activation, "activation_run_attempt": attempt,
        "original_archive_verified": False, "original_ci_artifacts_available": False,
        "database_revision_at_capture": ledger["database_revision"],
        "tracked_files": len(tracked), "tree_sha": tree, "manifest_sha256": manifest,
    }
