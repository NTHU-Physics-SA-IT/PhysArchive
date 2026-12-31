"""Rehearse rollback against a captured ledger OR a disposable synthetic successor.

No online or deployment mode. Execute as a separate isolated Python process.
"""

from __future__ import annotations

import argparse
import importlib.util
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import zipfile
import zlib
from collections.abc import Callable
from contextlib import nullcontext
from dataclasses import asdict
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS / "ci"))
try:
    from deployment_evidence import (
        MANIFEST, RECEIPT, EvidenceError, Identity, _git, digest, document,
        match, read_bundle, require, source_tree,
    )
    from deployment_reconstruction import HOST_ROOT
    from deployment_review import Policy, ReviewIndex
    from evidence_store import EvidenceStore
    from rollback_evidence import (
        Binding, check_preflight, check_previous, check_retained, load_original,
    )
finally:
    sys.path.pop(0)


def captured_activation(host: dict, request_id: str) -> dict:
    require(re.fullmatch(r"activation-[1-9][0-9]*", request_id), "Invalid captured request ID.")
    raw = host[HOST_ROOT + f"receipts/{request_id}.json"]
    receipt = document(raw)
    request = document(host[HOST_ROOT + f"requests/{request_id}.json"])
    run = int(request_id.split("-")[1])
    attempt = receipt["activation_workflow_run_attempt"]
    require(type(attempt) is int and attempt > 0 and "simulation_only" not in receipt
            and "simulation_only" not in request, "Invalid captured activation.")
    match(receipt, {
        "schema_version": 1, "kind": "production-activation", "outcome": "active",
        "github_environment": "production", "request_id": request_id,
        "activation_workflow_run_id": run, "resulting_active_sha": receipt["target_sha"],
    }, "captured activation")
    match(request, {
        "schema_version": 1, "request_id": request_id, "operation": "activate",
        "state": "ACTIVE", "phase": "finalized", "failure": None, "receipt_sha256": digest(raw),
        "workflow_run_id": run, "workflow_run_attempt": attempt, "target_sha": receipt["target_sha"],
        "source_ci_run_id": receipt["source_ci_run_id"],
        "source_ci_run_attempt": receipt["source_ci_run_attempt"],
        "previous_active_sha": receipt["previous_active_sha"],
    }, "captured activation request")
    return receipt


def compare_snapshot(binding: Binding, path: Path, pin: str) -> dict:
    """Read only the pinned capture. Never supply synthetic missing records here."""
    host = read_bundle(path, pin, snapshot=True)
    ledger = document(host[HOST_ROOT + "active.json"])
    current = ledger["active_sha"]
    request_id = ledger["activation_request_id"]
    active = captured_activation(host, request_id)
    require("simulation_only" not in ledger, "Synthetic ledger in host capture.")
    match(ledger, {
        "receipt_sha256": digest(host[HOST_ROOT + f"receipts/{request_id}.json"]),
        "activation_workflow": {"run_id": active["activation_workflow_run_id"],
                                "run_attempt": active["activation_workflow_run_attempt"]},
        "activated_at": active["completed_at"],
    }, "captured ledger")
    match(active, {
        "target_sha": current, "resulting_active_sha": current,
        "previous_active_sha": ledger["previous_active_sha"],
        "release_manifest_sha256": ledger["manifest_sha256"],
        "database_revision_after": ledger["database_revision"],
    }, "captured release order")
    check_previous(binding, ledger)
    sha = binding.identity.sha
    prefix = f"opt/pastexam-releases/{sha}/"
    require(all(host[prefix + name] == data for name, data in binding.release_metadata.items()),
            "Retained candidate mismatch.")
    retained = [Path(name).stem for name, raw in host.items()
                if name.startswith(HOST_ROOT + "receipts/activation-") and name.endswith(".json")
                and document(raw).get("target_sha") == sha]
    require(len(retained) == 1, "Unconfirmed previous activation.")
    check_retained(binding, ledger, host[prefix + ".activated"], captured_activation(host, retained[0]))
    return {"result": "historical-snapshot-match-only", "active_at_capture": current,
            "database_revision_at_capture": ledger["database_revision"]}


def local_files(binding: Binding) -> dict[str, bytes]:
    """Stand in for retained host files using a second source, the Mac Git database."""
    sha = binding.identity.sha
    tree = source_tree(sha)
    require(tree.tree_sha == binding.tree_sha and len(tree.objects) == binding.tracked_files,
            "Local Git tree differs from the archived tree.")
    objects = b"".join(oid.encode() + b"\n" for oid in tree.objects.values())
    stream = io.BytesIO(_git("cat-file", "--batch", data=objects))
    files = dict(binding.release_metadata)
    for name, expected in tree.objects.items():
        oid, kind, size = stream.readline().split()
        require(oid.decode() == expected and kind == b"blob" and name not in files
                and name != ".activated", "Invalid simulation source.")
        data = stream.read(int(size))
        require(stream.read(1) == b"\n" and digest(data) == tree.hashes[name],
                "Simulation blob mismatch.")
        files[name] = data
    return files


def load_controller():
    # Always use the operator's local code. Never import code from the archive.
    spec = importlib.util.spec_from_file_location(
        "offline_rollback_controller", SCRIPTS / "production-deployment-control.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def synthetic(control, root: Path, b: Binding, revision: str, files: dict[str, bytes],
              recheck: Callable[[], None]) -> dict:
    """Project an explicitly fictitious successor. No historical snapshot is used."""
    ident, target = b.identity, b.identity.sha
    successor = "f" * 40 if target != "f" * 40 else "e" * 40
    cfg = control.DeploymentConfig(
        state_root=root/"state", releases_root=root/"releases", active_link=root/"current",
        active_env=root/"active.env", mutation_lock=root/"lock", backup_root=root/"mock-backups",
        engine_path=root/"disabled", activation_contract_path=root/"disabled-contract",
        systemd_run="disabled", systemctl="disabled", docker="disabled", runtime_verification=False,
        internal_health_url="offline:", external_health_url="offline:",
    )
    cfg.active_env.write_text("offline_test=true\n")
    dispatched, invoked = [], []
    controller = control.DeploymentController(
        cfg, dispatch_worker=lambda rid, *, rollback: dispatched.append((rid, rollback)))
    store = controller.store
    store.initialize()
    release = cfg.releases_root / target
    for name, raw in files.items():
        path = release / name
        require(path.resolve().is_relative_to(release), "Unsafe simulated release path.")
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as f:
            f.write(raw)
    # Only within this temporary model do we assume a previous activation.
    marker = release / ".activated"
    marker.write_text(b.manifest_sha256 + "\n")
    assumed = {
        "schema_version": 1, "kind": "production-activation", "outcome": "active",
        "target_sha": target, "resulting_active_sha": target, "source_ci_run_id": ident.run,
        "source_ci_run_attempt": ident.attempt, "candidate_receipt_sha256": digest(files[RECEIPT]),
        "release_manifest_sha256": digest(files[MANIFEST]),
        "image_digests": document(files[RECEIPT])["image_digests"], "simulation_only": True,
        "database_revision_before": revision, "database_revision_after": revision,
        "health_outcome": "green", "restart_stability": "stable", "critical_error_count": 0,
        "migration_risk_class": 0,
    }
    active_dir = cfg.releases_root / successor
    active_dir.mkdir()
    stub = b"synthetic successor\n"
    (active_dir / MANIFEST).write_bytes(stub)
    (active_dir / ".activated").write_text(digest(stub) + "\n")
    active = control.ActiveRecord(
        schema_version=1, active_sha=successor, active_release_directory=str(active_dir),
        manifest_sha256=digest(stub), activation_request_id=None, activation_workflow=None,
        activated_at=control.utc_now(), database_revision=revision, previous_active_sha=target,
        receipt_reference=None, receipt_sha256=None,
    )
    store.seed_active(active)
    initial = cfg.active_ledger.read_bytes()

    def compare(candidate):
        recheck()
        current = store.load_active()
        store.verify_active_views(current)
        ledger = asdict(current)
        check_retained(b, ledger, marker.read_bytes(), assumed)
        require(dict(b.image_digests) == candidate["image_digests"], "Incorrect host images.")
        require(controller._expected_candidate_revision(candidate) == current.database_revision,
                "Candidate migration head differs from the ledger.")
        check_preflight(b, {
            "schema_version": 1, "target_sha": target, "outcome": "rollback-eligible",
            "current_active_sha": current.active_sha, "database_revision": current.database_revision,
            "manifest_sha256": candidate["manifest_sha256"],
            "candidate_receipt_sha256": candidate["candidate_receipt_sha256"],
        }, ledger=ledger)

    def offline_preflight(sha, contract):
        recheck()
        require((sha, contract.source_ci_run_id, contract.source_ci_run_attempt)
                == (target, ident.run, ident.attempt), "Rollback request identity mismatch.")
        candidate = control.verify_candidate(cfg, sha, contract, allow_activated=True)
        compare(candidate)
        return candidate

    changed = "0" * 12 if revision != "0" * 12 else "1" * 12

    def simulated_engine(request, candidate):
        require(cfg.mutation_lock in control._HELD_LOCKS, "Missing controller lock.")
        compare(candidate)
        rid = request["request_id"]
        require(store.load_request(rid)["state"] == "ROLLING_BACK", "Wrong engine state.")
        invoked.append(rid)
        refs = {}
        cfg.backup_root.mkdir(exist_ok=True)
        for key in ("postgres_backup_metadata", "postgres_backup_checksum", "minio_manifest"):
            file = cfg.backup_root / key
            file.write_text("TEST ONLY\n")
            refs[key] = str(file)
        scenario = request["workflow_run_id"]
        control.atomic_write_json(controller._engine_evidence_path(rid), {
            "schema_version": 1, "target_sha": target, "started_at": control.utc_now(),
            "completed_at": control.utc_now(), "observation_snapshots": 3,
            "database_revision_before": changed if scenario == 1 else revision,
            "database_revision_after": changed if scenario in (1, 2) else revision,
            "health_outcome": "green", "critical_error_count": 0, "restart_stability": "stable",
            **refs,
        })

    controller.preflight = offline_preflight
    controller._invoke_engine = simulated_engine

    def request(n):
        return control.RequestContract(1, f"rollback-offline-{n}", "rollback", target,
                                       ident.run, ident.attempt, n, 1)

    for number, expected in ((1, "ledger database revision"), (2, "database revision changed")):
        bad = request(number)
        controller.rollback_start(bad)
        try:
            controller.rollback_worker(bad.request_id)
        except control.DeploymentError as exc:
            require(expected in str(exc), "Unexpected failure reason.")
        else:
            raise EvidenceError("Unexpected database transition accepted.")
        require(store.load_request(bad.request_id)["state"] == "FAILED"
                and cfg.active_ledger.read_bytes() == initial, "Failure changed the active ledger.")
        store.verify_active_views(active)

    good = request(3)
    prepared = controller.rollback_start(good)
    require(prepared["state"] == "PREPARED" and not prepared["worker_dispatched"]
            and dispatched[-1] == (good.request_id, True),
            "Controller did not prepare and dispatch the simulated request.")
    result = controller.rollback_worker(good.request_id)
    require(result["worker_dispatched"], "Worker did not acknowledge the request.")
    final = store.load_active()
    store.verify_active_views(final)
    require(result["state"] == "ROLLED_BACK" and final.active_sha == target
            and final.previous_active_sha == successor and final.database_revision == revision,
            "Unexpected simulated state.")
    match(document(Path(final.receipt_reference).read_bytes()), {
        "kind": "production-rollback", "outcome": "rolled-back",
        "rollback_from_sha": successor, "rollback_to_sha": target,
        "candidate_receipt_sha256": b.candidate_receipt_sha256,
        "release_manifest_sha256": b.manifest_sha256, "source_ci_run_id": ident.run,
        "source_ci_run_attempt": ident.attempt, "database_revision_before": revision,
        "database_revision_after": revision,
    }, "simulated rollback receipt")
    require(controller.rollback_worker(good.request_id) == result
            and invoked == [request(n).request_id for n in (1, 2, 3)]
            and dispatched == [(rid, True) for rid in invoked], "Replay was not idempotent.")
    return {"result": "synthetic-previous-only", "assumed_prior_activation": True,
            "states": ["PREPARED", "ROLLING_BACK", "ROLLED_BACK"], "revision": revision,
            "db_mismatch_rejected": True, "db_drift_rejected": True,
            "failed_ledger_unchanged": True, "replay_idempotent": True,
            "simulated_receipt_matched": True, "simulation_only": True}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--target-sha", required=True)
    parser.add_argument("--source-ci-run-id", type=int, required=True)
    parser.add_argument("--source-ci-run-attempt", type=int, required=True)
    parser.add_argument("--proof-sha256")
    parser.add_argument("--inventory-sha256")
    parser.add_argument("--review-index", type=Path)
    parser.add_argument("--review-policy", type=Path)
    parser.add_argument("--review-policy-sha256")
    parser.add_argument("--review-head")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--host-snapshot", type=Path)
    mode.add_argument("--synthetic-previous-db", help="Assume previous activation at this revision.")
    parser.add_argument("--snapshot-sha256")
    flags = [flag.partition("=")[0] for flag in sys.argv[1:] if flag.startswith("--")]
    if len(flags) != len(set(flags)):
        parser.error("Duplicate option.")
    args = parser.parse_args()
    if (args.host_snapshot is None) != (args.snapshot_sha256 is None):
        parser.error("Supply an independent digest only with the host snapshot.")
    raw = (args.proof_sha256, args.inventory_sha256)
    review = (args.review_index, args.review_policy, args.review_policy_sha256, args.review_head)
    reviewed = any(v is not None for v in review)
    if (reviewed and (not all(review) or any(v is not None for v in raw))) or (
            not reviewed and not all(raw)):
        parser.error("Choose the four review options together or both unreviewed pins.")
    os.umask(0o077)
    sealed = False

    def guard(event, args):
        if event.startswith("socket.") or (sealed and event.startswith((
            "subprocess.", "os.spawn", "os.exec", "os.posix_spawn", "os.fork", "os.system",
        ))):
            raise EvidenceError("External activity blocked during rehearsal.")

    sys.addaudithook(guard)
    try:
        identity = Identity(args.target_sha, args.source_ci_run_id, args.source_ci_run_attempt)
        if reviewed:
            index = ReviewIndex(EvidenceStore(args.review_index),
                                Policy.load(args.review_policy, args.review_policy_sha256))
            b = index.resolve(args.review_head, args.directory, identity)
            lease = index.lease(args.review_head, b)
        else:
            b = load_original(args.directory, identity, proof_sha256=args.proof_sha256,
                              inventory_sha256=args.inventory_sha256)
            lease = nullcontext(lambda: None)
        files = local_files(b) if args.host_snapshot is None else None
        with lease as recheck:
            sealed = True
            if args.host_snapshot is not None:
                report = compare_snapshot(b, args.host_snapshot, args.snapshot_sha256)
            else:
                control = load_controller()
                with tempfile.TemporaryDirectory(prefix="offline-rollback-") as tmp:
                    root = Path(tmp).resolve()
                    report = synthetic(control, root, b, args.synthetic_previous_db, files, recheck)
                require(not root.exists(), "Temporary controller state was not removed.")
                report["temporary_state_removed"] = True
    except EvidenceError as exc:
        print(f"Rehearsal rejected. {exc}", file=sys.stderr)
        return 1
    except (KeyError, ValueError, TypeError, OSError, RuntimeError, EOFError,
            zipfile.BadZipFile, zlib.error, subprocess.SubprocessError):
        print("Rehearsal rejected. Check offline inputs and local controller.", file=sys.stderr)
        return 1
    print(json.dumps({
        "review_matched": reviewed, "production_approved": False,
        "review_mode": "offline-test" if reviewed else "unreviewed-pins",
        **report, "target_sha": identity.sha, "source_ci_run_id": identity.run,
        "source_ci_run_attempt": identity.attempt, "proof_sha256": b.proof_sha256,
        "inventory_sha256": b.inventory_sha256, "tracked_files": b.tracked_files,
        "tree_sha": b.tree_sha, "candidate_receipt_sha256": b.candidate_receipt_sha256,
        "manifest_sha256": b.manifest_sha256, "deployment_authorized": False,
        "rollback_authorized": False, "online_checks_performed": False, "rollback_performed": False,
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
