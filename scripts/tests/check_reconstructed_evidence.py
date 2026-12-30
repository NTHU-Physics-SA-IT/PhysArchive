"""Run the private capture checks explicitly. No production credentials are needed."""

import argparse
import hashlib
import json
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

if __name__ == "__main__" and sys.flags.isolated:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

import simulate_reconstructed_rollback as drill

CLI = Path(__file__).resolve().parents[1] / "ci" / "verify_deployment_evidence.py"
PROOF_PIN = "43f68433cfc5d38d6bf2a75cad6c9b6f877c35a66eae058656c4934242959ed7"
HOST_PIN = "7f1a7b504379e4f0f2792ed311f87ef2649a4fcd62fb8f051a54eb85259ac5ab"
CASES = (
    ("current", "a67eccf55dd3b9fec5392972334d94312fd835f3", 35482683696, 37095395635, 1),
    ("previous", "30b37e2ca2efd11e662c122b9c0cc888f5590596", 35446646324, 35450514899, 2),
)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def altered_copy(source, destination, entry):
    """Repair the internal checksum after modifying one receipt in a disposable copy."""
    with zipfile.ZipFile(source) as archive:
        files = {name: archive.read(name) for name in archive.namelist()}
    before = files[entry]
    files[entry] += b"\n"
    row = f"{digest(before)}  {entry}\n".encode()
    if files["SHA256SUMS"].count(row) != 1:
        raise ValueError("Fixture receipt missing from inventory.")
    files["SHA256SUMS"] = files["SHA256SUMS"].replace(
        row, f"{digest(files[entry])}  {entry}\n".encode()
    )
    with zipfile.ZipFile(destination, "x", zipfile.ZIP_DEFLATED) as copy:
        for name, data in files.items():
            copy.writestr(name, data)
    return destination


def check(options, expected=None):
    args = [sys.executable, "-I", "-B", str(CLI)]
    for name, value in options.items():
        args.extend((f"--{name}", str(value)))
    result = subprocess.run(args, capture_output=True, timeout=90)
    if expected is None:
        return (result.returncode == 1 and not result.stdout
                and result.stderr.startswith(b"Evidence rejected."))
    if result.returncode != 0:
        return False
    data = json.loads(result.stdout)
    return all(type(data.get(k)) is type(v) and data[k] == v for k, v in expected.items())


def simulation_checks(bundle, snapshot):
    host = drill.read_bundle(snapshot, HOST_PIN, snapshot=True)
    reports = drill.verified_reports(bundle, snapshot, host)
    current, previous = CASES[0][1], CASES[1][1]
    ledger_path = drill.HOST_ROOT + "active.json"
    ledger = json.loads(host[ledger_path])
    expected = {
        "status": "offline-snapshot-match-only",
        "projected_active_sha": previous, "projected_previous_sha": current,
        "database_revision_at_capture": "c3f8a1d6e9b2",
        "deployment_authorized": False, "live_preflight_performed": False,
        "online_checks_performed": False, "rollback_performed": False,
    }
    result = drill.simulate(host, reports, previous)
    yield "project previous release", all(
        type(result.get(k)) is type(v) and result[k] == v for k, v in expected.items()
    )

    def reject(target=previous, *, inputs=reports, capture=host):
        try:
            drill.simulate(capture, inputs, target)
        except drill.EvidenceError:
            return True
        return False

    yield "reject current release", reject(current)
    yield "reject truncated SHA", reject(previous[:8])
    yield "reject an unrecorded version", reject("0" * 40)
    for key, value in (
        ("previous_active_sha", current),
        ("database_revision", "000000000000"),
    ):
        altered = json.dumps(ledger | {key: value}).encode()
        yield f"reject ledger drift in {key}", reject(capture=host | {ledger_path: altered})
    for role, sha, _, activation, _ in CASES:
        other = previous if sha == current else current
        activation_record = host[drill.HOST_ROOT + f"receipts/activation-{activation}.json"]
        changes = (
            ("candidate_receipt_sha256", reports[other]["candidate_receipt_sha256"]),
            ("candidate_receipt_sha256", digest(activation_record)),
            ("manifest_sha256", reports[other]["manifest_sha256"]),
            ("source_ci_run_id", reports[other]["source_ci_run_id"]),
            ("source_ci_run_attempt", 2),
            ("source_ci_run_attempt", True),
            ("database_revision_at_capture", "000000000000"),
            ("deployment_authorized", True),
            ("mode", "original"),
        )
        for index, (field, value) in enumerate(changes, 1):
            modified = reports | {sha: reports[sha] | {field: value}}
            yield f"reject {role} case {index} ({field})", reject(inputs=modified)
        missing = dict(reports[sha])
        del missing["candidate_receipt_sha256"]
        yield f"reject missing {role} candidate digest", reject(inputs=reports | {sha: missing})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--host-snapshot", type=Path, required=True)
    args = parser.parse_args()
    bundle, host = args.bundle, args.host_snapshot
    if digest(bundle.read_bytes()) != PROOF_PIN or digest(host.read_bytes()) != HOST_PIN:
        raise SystemExit("Expected the unmodified phase-one ZIP files.")
    passed = 0
    for i, (role, sha, run, activation, attempt) in enumerate(CASES):
        with tempfile.TemporaryDirectory() as temp:
            other = CASES[1 - i]
            identity = {"release-sha": sha, "source-ci-run-id": run, "source-ci-run-attempt": 1}
            history = {"mode": "reconstructed", "bundle": bundle, "host-snapshot": host, **identity}
            original = {"mode": "original", "bundle": bundle, "expected-sha256": PROOF_PIN,
                        "source-archive": bundle, **identity}
            with zipfile.ZipFile(host) as captured:
                candidate_bytes = captured.read(
                    f"opt/pastexam-releases/{sha}/candidate-receipt.json"
                )
            expected = {
                "status": "verified-for-review-only", "deployment_authorized": False,
                "original_archive_verified": False, "role_at_capture": role,
                "release_sha": sha, "source_ci_run_id": run, "source_ci_run_attempt": 1,
                "candidate_receipt_sha256": digest(candidate_bytes),
                "tracked_files": 632, "activation_run_id": activation,
                "activation_run_attempt": attempt, "database_revision_at_capture": "c3f8a1d6e9b2",
            }
            bad_proof = altered_copy(bundle, Path(temp) / "proof.zip",
                                     f"releases/{sha}/candidate-receipt.json")
            bad_host = altered_copy(host, Path(temp) / "snapshot.zip",
                                    f"opt/pastexam-releases/{sha}/candidate-receipt.json")
            tests = [
                ("historical proof", history, expected),
                ("reject wrong CI run", history | {"source-ci-run-id": other[2]}, None),
                ("reject wrong attempt", history | {"source-ci-run-attempt": 2}, None),
                ("reject wrong release", history | {"release-sha": other[1]}, None),
                ("reject altered proof", history | {"bundle": bad_proof}, None),
                ("reject altered snapshot", history | {"host-snapshot": bad_host}, None),
                ("reject original mode", original, None),
                ("reject mixed modes", original | {"host-snapshot": host}, None),
            ]
            for label, options, wanted in tests:
                ok = check(options, wanted)
                print(role, label, "PASS" if ok else "FAIL")
                passed += int(ok)
    total = len(CASES) * len(tests)
    print(f"Historical proof checks — {passed}/{total} passed")
    if passed != total:
        return 1
    results = list(simulation_checks(bundle, host))
    for label, ok in results:
        print(label, "PASS" if ok else "FAIL")
    matches = sum(ok for _, ok in results)
    print(f"Simulation checks — {matches}/{len(results)} passed")
    return int(matches != len(results))


if __name__ == "__main__":
    raise SystemExit(main())
