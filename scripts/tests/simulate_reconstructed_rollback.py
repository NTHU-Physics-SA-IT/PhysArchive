"""Compare both reconstructed releases to the captured ledger. Offline simulation only."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import zipfile
import zlib
from pathlib import Path

CI = Path(__file__).resolve().parents[1] / "ci"
sys.path.insert(0, str(CI))
try:
    from deployment_evidence import (
        MANIFEST, RECEIPT, EvidenceError, digest, document, match, read_bundle, require,
    )
    from deployment_reconstruction import (
        CAPTURE, CURRENT, HOST_PIN, HOST_ROOT, PREVIOUS, RECOVERY_PIN,
    )
finally:
    sys.path.pop(0)


def verified_reports(bundle: Path, snapshot: Path, host: dict[str, bytes]) -> dict:
    """Use the real CLI. The source run comes from the pinned host activation record."""
    reports = {}
    for sha, (_, run_id, _) in CAPTURE.items():
        activation = document(host[HOST_ROOT + f"receipts/activation-{run_id}.json"])
        result = subprocess.run(
            [
                sys.executable, "-I", "-B", str(CI / "verify_deployment_evidence.py"),
                "--mode", "reconstructed", "--bundle", str(bundle),
                "--host-snapshot", str(snapshot), "--release-sha", sha,
                "--source-ci-run-id", str(activation["source_ci_run_id"]),
                "--source-ci-run-attempt", str(activation["source_ci_run_attempt"]),
            ],
            capture_output=True, timeout=90, stdin=subprocess.DEVNULL,
        )
        require(result.returncode == 0, "Historical proof verification failed.")
        reports[sha] = document(result.stdout)
    return reports


def simulate(host: dict[str, bytes], reports: dict, target: str) -> dict:
    """Project the ledger transition without writing any request, receipt or state."""
    ledger = document(host[HOST_ROOT + "active.json"])
    match(ledger, {"schema_version": 1, "active_sha": CURRENT, "previous_active_sha": PREVIOUS},
          "snapshot order")
    require(target != ledger["active_sha"] and target == ledger["previous_active_sha"],
            "Target must be the exact previous release at capture.")
    revision = ledger["database_revision"]
    require(isinstance(revision, str) and bool(revision), "Missing database revision.")

    # The host side is calculated from independent file bytes, never from the CLI report.
    for sha, (role, activation_id, attempt) in CAPTURE.items():
        prefix = f"opt/pastexam-releases/{sha}/"
        manifest_hash = digest(host[prefix + MANIFEST])
        candidate_hash = digest(host[prefix + RECEIPT])
        candidate = document(host[prefix + RECEIPT])
        activation_bytes = host[HOST_ROOT + f"receipts/activation-{activation_id}.json"]
        activation = document(activation_bytes)
        source = {
            "source_ci_run_id": candidate["source_ci_run_id"],
            "source_ci_run_attempt": candidate["source_ci_run_attempt"],
        }
        bindings = {"candidate_receipt_sha256": candidate_hash, **source}
        match(candidate, {"source_sha": sha, "release_manifest_sha256": manifest_hash},
              "captured candidate")
        match(activation, {
            **bindings, "target_sha": sha, "resulting_active_sha": sha,
            "release_manifest_sha256": manifest_hash, "outcome": "active",
            "database_revision_before": revision, "database_revision_after": revision,
        }, "captured activation")
        if sha == CURRENT:
            match(ledger, {"receipt_sha256": digest(activation_bytes),
                           "manifest_sha256": manifest_hash}, "active ledger")
            match(activation, {"previous_active_sha": target}, "previous release")
        match(reports[sha], {
            **bindings, "manifest_sha256": manifest_hash, "release_sha": sha,
            "bundle_sha256": RECOVERY_PIN, "host_snapshot_sha256": HOST_PIN,
            "activation_run_id": activation_id, "activation_run_attempt": attempt,
            "role_at_capture": role, "database_revision_at_capture": revision,
            "mode": "reconstructed", "status": "verified-for-review-only",
            "deployment_authorized": False, "online_checks_performed": False,
            "original_archive_verified": False, "original_ci_artifacts_available": False,
        }, "verifier output and host snapshot")

    return {
        "status": "offline-snapshot-match-only",
        "deployment_authorized": False, "online_checks_performed": False,
        "live_preflight_performed": False, "rollback_performed": False,
        "active_at_capture": CURRENT, "previous_at_capture": PREVIOUS,
        "projected_active_sha": target, "projected_previous_sha": CURRENT,
        "database_revision_at_capture": revision,
        "evidence": [reports[CURRENT], reports[PREVIOUS]],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--bundle", required=True, type=Path)
    parser.add_argument("--host-snapshot", required=True, type=Path)
    parser.add_argument("--target-sha", required=True)
    flags = [token.partition("=")[0] for token in sys.argv[1:] if token.startswith("--")]
    if len(flags) != len(set(flags)):
        parser.error("Specify each option exactly once.")
    args = parser.parse_args()
    try:
        host = read_bundle(args.host_snapshot, HOST_PIN, snapshot=True)
        reports = verified_reports(args.bundle, args.host_snapshot, host)
        result = simulate(host, reports, args.target_sha)
    except EvidenceError as exc:
        print(f"Simulation rejected. {exc}", file=sys.stderr)
        return 1
    except (OSError, ValueError, TypeError, KeyError, RuntimeError, EOFError,
            subprocess.SubprocessError, zipfile.BadZipFile, zlib.error):
        print("Simulation rejected. Check capture and local Git objects.", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
