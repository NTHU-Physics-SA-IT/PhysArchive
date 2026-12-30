"""Exercise the offline CLIs with disposable keys. Only a simulated review is produced."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
CLI = HERE.parent / "ci/review_deployment_evidence.py"
SIMULATOR = HERE / "simulate_archived_rollback.py"


def require(ok, name):
    if not ok:
        raise RuntimeError("Unexpected offline result in " + name)


def invoke(command, *, deny=None, code=1):
    result = subprocess.run(
        [sys.executable, "-I", "-B", "-S", *command], stdin=subprocess.DEVNULL,
        env={"PATH": os.environ["PATH"], "GIT_ALLOW_PROTOCOL": "", "GIT_NO_LAZY_FETCH": "1"},
        capture_output=True, timeout=180,
    )
    if deny is not None:
        require(result.returncode == code and not result.stdout and deny.encode() in result.stderr,
                "expected rejection " + deny)
        return
    require(result.returncode == 0 and not result.stderr, Path(command[0]).name)
    obj = json.loads(result.stdout)
    if "issued_at" not in obj:
        for field in ("rollback_authorized", "deployment_authorized", "production_approved",
                      "online_checks_performed"):
            require(obj[field] is False, field)
    return result.stdout


def run(root, a):
    def keygen(*args, message=b""):
        return subprocess.run(["/usr/bin/ssh-keygen", *args], input=message, check=True,
                              env={}, cwd=root, timeout=15, capture_output=True).stdout

    signers = {}
    for principal, role in (("demo-a", "intake"), ("demo-b", "reviewer")):
        keygen("-q", "-t", "ed25519", "-C", "", "-N", "", "-f", principal)
        signers[principal] = {"role": role, "key": (root / (principal + ".pub")).read_text().strip()}
    policy = root / "policy.json"
    policy.write_text(json.dumps({"schema_version": 1, "scope": "offline-test",
                                  "repository": "NTHU-Physics-SA-IT/PhysArchive", "signers": signers}))
    pin = hashlib.sha256(policy.read_bytes()).hexdigest()
    history = root / "review"
    head = "0" * 64
    common = [CLI, "--index", history, "--policy", policy, "--policy-sha256", pin, "--head"]
    target = ["--target-sha", a.target_sha, "--source-ci-run-id", str(a.source_ci_run_id),
              "--source-ci-run-attempt", str(a.source_ci_run_attempt)]
    evidence = ["--directory", a.directory]
    pins = ["--proof-sha256", a.proof_sha256, "--inventory-sha256", a.inventory_sha256]
    message, signature = root / "message", root / "signature"

    def decision(action, who):
        args = [*target, "--action", action, "--signer", who]
        if action != "revoke":
            args.extend(evidence + pins)
        data = invoke([*common, head, "draft", *args])
        obj = json.loads(data)
        require(obj["action"] == action and obj["signer"] == who
                and obj["previous_sha256"] == head and obj["scope"] == "offline-test", "draft")
        message.write_bytes(data)
        submit = [*common, head, "append", *args, "--message", message, "--signature", signature]

        def sign(key):
            return keygen("-Y", "sign", "-n", "physarchive-offline-review-v1", "-f", key,
                          message=data)

        if action == "approve":
            signature.write_bytes(sign("demo-a"))
            invoke(submit, deny="Offline review signature rejected")
        signature.write_bytes(sign(who))
        if action == "revoke":
            wrong = submit.copy()
            wrong[wrong.index("revoke")] = "reject"
            invoke(wrong, deny="Inconsistent requested decision")
        value = json.loads(invoke(submit))
        require(value["previous_sha256"] == head and value["head"] != head, "checkpoint")
        return value["head"]

    require(json.loads(invoke([*common, head, "init"]))["records"] == 0, "initialization")
    head = decision("submit", "demo-a")
    check = ["check", *evidence, *target]
    invoke([*common, head, *check], deny="No current independent approval")
    invoke([*common, head, "draft", *target, "--action", "approve", "--signer", "demo-a",
            *evidence, *pins], deny="Signer not authorized")
    head = decision("approve", "demo-b")
    current = json.loads(invoke([*common, head, *check]))
    subject = current["subject"]
    require(current["review_matched"] and subject["proof_sha256"] == a.proof_sha256
            and subject["inventory_sha256"] == a.inventory_sha256, "signed pins")
    invoke([*common, head, *check[:-1], str(a.source_ci_run_attempt + 1)],
           deny="No current independent approval")
    altered = root / "altered"
    altered.mkdir(mode=0o700)
    for path in a.directory.iterdir():
        if path.name in ("candidate.tar.gz", "commit.pack", "proof.zip", "proof.zip.sha256", "SHA256SUMS"):
            require(path.is_file() and not path.is_symlink(), "test copy")
            (altered / path.name).write_bytes(path.read_bytes())
    with (altered / "candidate.tar.gz").open("ab") as stream:
        stream.write(b"tampered")
    invoke([*common, head, "check", "--directory", altered, *target], deny="Archive inventory mismatch")
    simulation = [SIMULATOR, *target, *evidence, "--review-index", history, "--review-policy",
                  policy, "--review-policy-sha256", pin, "--review-head"]
    scenario = ["--synthetic-previous-db", a.synthetic_previous_db]
    invoke([*simulation, head, *scenario, *pins], deny="Choose the four review", code=2)
    if a.expect_not_previous:
        invoke([*simulation, head, "--host-snapshot", a.expect_not_previous,
                "--snapshot-sha256", a.snapshot_sha256], deny="Inconsistent canonical previous release")
    result = json.loads(invoke([*simulation, head, *scenario]))
    require(result["review_matched"] and result["simulation_only"] and not result["rollback_performed"]
            and result["simulated_receipt_matched"] and result["temporary_state_removed"]
            and result["db_drift_rejected"] and result["db_mismatch_rejected"]
            and result["failed_ledger_unchanged"] and result["replay_idempotent"]
            and result["candidate_receipt_sha256"] == subject["candidate_receipt_sha256"], "simulation")
    old = head
    head = decision("revoke", "demo-b")
    invoke([*simulation, old, *scenario], deny="Stale or inconsistent review checkpoint")
    invoke([*simulation, head, *scenario], deny="No current independent approval")
    audit = json.loads(invoke([*common, head, "audit"]))
    require(audit["records"] == 3 and audit["decisions"] == ["revoke"], "revocation history")
    return {
        "disposable_test_identities": len(signers), "signed_test_events": audit["records"],
        "last_test_action": "revoke", "simulation_before_revocation": result,
        "snapshot_not_previous_rejected": bool(a.expect_not_previous),
        "rejected": ["pending", "self-approval", "wrong-signature", "wrong-attempt",
                     "altered-package", "mixed-inputs", "wrong-action", "stale-head", "revoked"],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--target-sha", required=True)
    parser.add_argument("--source-ci-run-id", type=int, required=True)
    parser.add_argument("--source-ci-run-attempt", type=int, required=True)
    parser.add_argument("--proof-sha256", required=True)
    parser.add_argument("--inventory-sha256", required=True)
    parser.add_argument("--synthetic-previous-db", required=True)
    parser.add_argument("--expect-not-previous", type=Path, help="Negative fixture only.")
    parser.add_argument("--snapshot-sha256")
    a = parser.parse_args()
    if (a.expect_not_previous is None) != (a.snapshot_sha256 is None):
        parser.error("Supply negative capture and its independent hash together.")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="disposable-review-") as tmp:
        result = run(Path(tmp), a)
    require(not Path(tmp).exists(), "temporary key removal")
    print(json.dumps({**result, "temporary_keys_and_history_removed": True}, sort_keys=True))


if __name__ == "__main__":
    main()
