"""Check a dedicated operator signature on a short-lived transition. Never dispatch."""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import time
from pathlib import Path

if __name__ == "__main__" and sys.flags.isolated:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from classify_ci_mode import GitHubActionsAPI
from deployment_evidence import ROOT, Identity, _git, digest, document, match, require
from deployment_reconstruction import CURRENT, PREVIOUS
from deployment_review import read_input
from deployment_run_evidence import EXPECTED_REPOSITORY_ID
from deployment_vault import encode
from historical_main_full import verify_main_full
from review_signatures import HISTORICAL_NAMESPACE as NAMESPACE, validate_signers, verify_historical_signature
from validate_production_deploy_authority import GitHubAPI, authorize_production_deploy
from verify_deployment_evidence import REPOSITORY

POLICY = Path(__file__).with_name("production_historical_policy.json")
CONTEXT = {"schema_version": 1, "scope": "production-historical-rollback-v1", "repository": REPOSITORY}
# SHA-256 of each canonical historical_release_facts record. Neither pin is approval.
FACT_PINS = {
    CURRENT: "053c123c6558b23ba42bc1c37c514d3ec81745d67143b807e93caa517894b048",
    PREVIOUS: "5d8e10145258133d491b00005b57fd820ec23b41a42596b30094667fd8caec41",
}
ACTIVE_PIN = "8b6bf65a76f028329175cfaa14f76aa326c4a10e0f1107f618a508cd450e57bd"
FACT_FIELDS = {
    "target_sha", "source_ci_run_id", "source_ci_run_attempt", "database_revision",
    "manifest_sha256", "candidate_receipt_sha256", "package_sha256", "image_digests",
    "activation_request_id", "activation_receipt_sha256", "evidence_sha256",
    "original_ci_artifacts_available", "original_archive_verified",
}
LIFETIME = 1800


def now() -> int:
    return int(time.time())


def request_id(statement: dict) -> str:
    return "history-" + digest(encode(statement))


def descendant(older: str, newer: str) -> bool:
    try:
        _git("merge-base", "--is-ancestor", older, newer)
        return True
    except subprocess.CalledProcessError:
        return False


def operator(raw: bytes) -> dict:
    data = document(raw)
    require(data.get("enabled") is True, "Historical exception disabled.")
    person = data.get("operator")
    match(data, {**CONTEXT, "enabled": True, "operator": person},
          "historical approval policy", exact=True)
    require(type(person) is dict and set(person) == {"login", "key"}
            and type(person["login"]) is str and re.fullmatch(
                r"[a-z][a-z0-9-]{0,38}", person["login"])
            and not person["login"].endswith("-") and "--" not in person["login"],
            "Missing or invalid operator.")
    validate_signers({person["login"]: person["key"]})
    return person


def fresh(statement: dict) -> None:
    issued = statement["issued_at"]
    require(type(issued) is int and 0 < issued <= now() < issued + LIFETIME
            and statement["expires_at"] == issued + LIFETIME, "Invalid permit time.")


def draft(policy: bytes, facts: dict, main: str, active: str, receipt: str,
          *, issued: int | None = None) -> dict:
    """The signature and host checkpoint must bind these exact bytes."""
    person = operator(policy)
    target = facts["target_sha"]
    require(set(facts) == FACT_FIELDS and target in FACT_PINS
            and digest(encode(facts)) == FACT_PINS[target], "Unreviewed reconstruction.")
    require(all(type(v) is str and re.fullmatch("[0-9a-f]{40}", v) for v in (main, active))
            and type(receipt) is str and re.fullmatch("[0-9a-f]{64}", receipt)
            and descendant(active, main), "Invalid workflow or active identity.")
    if target == PREVIOUS:
        require(active == CURRENT and receipt == ACTIVE_PIN, "Not the captured transition.")
    else:
        require(active not in (CURRENT, PREVIOUS) and descendant(CURRENT, active),
                "Expected a new successor of the historical release.")
    issued = now() if issued is None else issued
    require(type(issued) is int, "Expected integer issue time.")
    statement = {
        **CONTEXT, **facts, "main_sha": main, "actor": person["login"],
        "policy_sha256": digest(policy), "issued_at": issued, "expires_at": issued + LIFETIME,
        "active_sha": active, "active_receipt_sha256": receipt,
    }
    fresh(statement)
    return statement


def verify(policy: bytes, envelope: dict, main: str, actor: str, identity: Identity) -> dict:
    person = operator(policy)
    require(set(envelope) == {"statement", "signature"} and type(envelope["statement"]) is dict,
            "Expected the exact signed envelope.")
    supplied = envelope["statement"]
    require(FACT_FIELDS <= supplied.keys() and type(supplied.get("issued_at")) is int,
            "Missing statement fields.")
    match(supplied, {"target_sha": identity.sha, "source_ci_run_id": identity.run,
                     "source_ci_run_attempt": identity.attempt, "actor": actor.lower()},
          "dispatch identity")
    expected = draft(policy, {name: supplied[name] for name in FACT_FIELDS}, main,
                     supplied.get("active_sha"), supplied.get("active_receipt_sha256"),
                     issued=supplied["issued_at"])
    match(supplied, expected, "historical statement", exact=True)
    signature = envelope["signature"]
    require(type(signature) is str and signature.isascii(), "Missing detached signature.")
    verify_historical_signature(person["login"], person["key"], encode(expected),
                                signature.encode("ascii"))
    fresh(expected)
    return expected


def check_host(statement: dict, status: dict, observation: dict, preflight: dict | None) -> None:
    active, target = statement["active_sha"], statement["target_sha"]
    revision = statement["database_revision"]
    match(status, {"schema_version": 1}, "status version")
    require(type(status.get("active")) is dict, "Missing ledger.")
    match(status["active"], {
        "schema_version": 1, "active_sha": active, "previous_active_sha": target,
        "database_revision": revision, "receipt_sha256": statement["active_receipt_sha256"],
    }, "current activation and canonical previous")
    match(observation, {
        "schema_version": 1, "current_active_sha": active, "failed_stage": None,
        "expected_revision": revision, "db_current_revision": revision,
        "migration_delta": 0, "schema_match": True,
    }, "live revision", exact=True)
    if preflight is None:
        return
    match(preflight, {
        "schema_version": 1, "current_active_sha": active, "target_sha": target,
        "database_revision": revision, "outcome": "rollback-eligible",
        "manifest_sha256": statement["manifest_sha256"],
        "candidate_receipt_sha256": statement["candidate_receipt_sha256"],
    }, "historical preflight", exact=True)


def check_result(statement: dict, state: dict, receipt: bytes, ledger: dict, run: int) -> None:
    """Report the exact committed result even if approval has since expired."""
    active, target = statement["active_sha"], statement["target_sha"]
    common = {
        "schema_version": 1, "request_id": request_id(statement), "target_sha": target,
        "previous_active_sha": active, "source_ci_run_id": statement["source_ci_run_id"],
        "source_ci_run_attempt": statement["source_ci_run_attempt"],
    }
    require(state.get("phase") in ("finalized", "finalized-recovery"), "Unfinished historical request.")
    match(state, {**common, "state": "ROLLED_BACK", "operation": "rollback",
                  "workflow_run_id": run, "workflow_run_attempt": 1, "receipt_sha256": digest(receipt),
                  "failure": None}, "terminal request")
    match(document(receipt), {
        **common, "kind": "production-rollback", "outcome": "rolled-back",
        "activation_workflow_run_id": run, "activation_workflow_run_attempt": 1,
        "github_environment": "production", "resulting_active_sha": target,
        "rollback_from_sha": active, "rollback_to_sha": target,
        "database_revision_before": statement["database_revision"],
        "database_revision_after": statement["database_revision"],
        "release_manifest_sha256": statement["manifest_sha256"],
        "candidate_receipt_sha256": statement["candidate_receipt_sha256"],
        "image_digests": statement["image_digests"], "migration_risk_class": 0,
        "health_outcome": "green", "critical_error_count": 0, "restart_stability": "stable",
    }, "historical rollback receipt")
    match(ledger, {"schema_version": 1, "active_sha": target, "previous_active_sha": active,
                   "database_revision": statement["database_revision"], "receipt_sha256": digest(receipt),
                   "activation_request_id": request_id(statement),
                   "manifest_sha256": statement["manifest_sha256"]}, "committed ledger")


def online(phase: str) -> None:
    env = os.environ
    main = env["GITHUB_SHA"]
    workflow = f"{REPOSITORY}/.github/workflows/rollback-production.yml@refs/heads/main"
    require(env["GITHUB_REPOSITORY"] == REPOSITORY
            and env["GITHUB_REPOSITORY_ID"] == str(EXPECTED_REPOSITORY_ID)
            and env["GITHUB_EVENT_NAME"] == "workflow_dispatch"
            and env["GITHUB_REF"] == "refs/heads/main" and env["GITHUB_REF_PROTECTED"].lower() == "true"
            and env["GITHUB_WORKFLOW_REF"] == workflow and env["GITHUB_WORKFLOW_SHA"] == main
            and env["GITHUB_RUN_ATTEMPT"] == "1" and re.fullmatch("[1-9][0-9]*", env["GITHUB_RUN_ID"])
            and env["EVIDENCE_SOURCE"] == "historical-exception"
            and env["GITHUB_ACTOR"].lower() == env["GITHUB_TRIGGERING_ACTOR"].lower(),
            "Expected a first attempt from protected main.")
    identity = Identity(env["TARGET_SHA"], int(env["SOURCE_RUN"]), int(env["SOURCE_ATTEMPT"]))
    raw = env["HISTORICAL_APPROVAL"].encode()
    require(0 < len(raw) <= 16384, "Missing or oversized authorization.")
    envelope = document(raw)
    folder = Path(env["RUNNER_TEMP"])

    def read(name: str) -> dict:
        return document(read_input(folder / name))

    if phase == "result":
        statement = envelope["statement"]
        require(request_id(statement) == env["EXPECTED_TICKET"], "Unexpected completed request.")
        receipt = read_input(folder / "production-rollback-receipt.json")
        check_result(statement, read("rollback-state.json"), receipt,
                     read("rollback-after.json")["active"], int(env["GITHUB_RUN_ID"]))
        # The complete receipt contains private host backup references.
        with (folder / "historical-rollback-summary.json").open("xb") as output:
            output.write(encode({
                "schema_version": 1, "kind": "historical-rollback-summary",
                "request_id": request_id(statement), "outcome": "rolled-back",
                "receipt_sha256": digest(receipt), "workflow_run_id": int(env["GITHUB_RUN_ID"]),
                "workflow_run_attempt": 1, "target_sha": identity.sha,
            }))
        return

    statement = verify(read_input(POLICY), envelope, main, env["GITHUB_ACTOR"], identity)
    ticket = request_id(statement)
    if phase != "authorize" or "EXPECTED_TICKET" in env:
        require(env["EXPECTED_TICKET"] == ticket, "Approval changed across jobs.")
        require(env["EXPECTED_MANIFEST"] == statement["manifest_sha256"]
                and env["EXPECTED_RECEIPT"] == statement["candidate_receipt_sha256"],
                "Changed output binding.")
    if phase in ("host", "final"):
        match(read("historical-check.json"), {
            "schema_version": 1, "request_id": ticket, "outcome": "historical-match",
        }, "host checkpoint", exact=True)
        check_host(statement, read("production-status.json"), read("historical-observe.json"),
                   read("rollback-preflight.json") if phase == "final" else None)
        if phase == "host":
            return
    api_url = "https://api.github.com"
    token = env["GITHUB_TOKEN"]
    verify_main_full(GitHubActionsAPI(api_url=api_url, repository=REPOSITORY, token=token), identity)
    if phase == "final":
        authorize_production_deploy(REPOSITORY, main, "main", env["GITHUB_ACTOR"],
            env["GITHUB_TRIGGERING_ACTOR"], ROOT / ".github/production-deploy-authority.json",
            GitHubAPI(api_url, token))
    fresh(statement)
    if phase == "authorize":
        with Path(env["GITHUB_OUTPUT"]).open("a", encoding="ascii") as stream:
            stream.write(f"ticket={ticket}\n")
            for key in ("manifest_sha256", "candidate_receipt_sha256"):
                stream.write(f"{key}={statement[key]}\n")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    build = sub.add_parser("draft")
    build.add_argument("facts", type=Path)
    build.add_argument("target", choices=tuple(FACT_PINS))
    build.add_argument("main")
    build.add_argument("active")
    build.add_argument("receipt")
    seal = sub.add_parser("assemble")
    for name in ("statement", "signature"):
        seal.add_argument(name, type=Path)
    sub.add_parser("authorize")
    sub.add_parser("host")
    sub.add_parser("final")
    sub.add_parser("result")
    args = parser.parse_args()
    try:
        if args.command == "draft":
            facts = document(read_input(args.facts))
            statement = draft(read_input(POLICY), facts[args.target], args.main, args.active, args.receipt)
            sys.stdout.buffer.write(encode(statement))
        elif args.command == "assemble":
            raw = read_input(args.statement)
            data = document(raw)
            require(raw == encode(data), "Expected a canonical statement.")
            identity = Identity(data["target_sha"], data["source_ci_run_id"], data["source_ci_run_attempt"])
            envelope = {"statement": data, "signature": read_input(args.signature, 4096).decode("ascii")}
            verify(read_input(POLICY), envelope, data["main_sha"], data["actor"], identity)
            sys.stdout.buffer.write(encode(envelope))
        else:
            online(args.command)
        return 0
    except (ValueError, KeyError, TypeError, RuntimeError, AttributeError, RecursionError,
            OSError, subprocess.SubprocessError):
        print("Historical rollback denied. Check policy, signatures and evidence.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
