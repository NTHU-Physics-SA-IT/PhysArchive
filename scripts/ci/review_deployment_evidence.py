"""Draft and verify offline decisions. This tool never signs or authorizes deployments."""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import Path

if __name__ == "__main__" and sys.flags.isolated:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

import deployment_review as review
from deployment_evidence import EvidenceError, Identity, document, match, require
from evidence_store import EvidenceStore
from historical_rollback import HistoricalPolicy, load_pair, project
from rollback_evidence import load_original


def parse() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--historical-pair", action="store_true",
                        help="Use the separate historical rehearsal policy and index only.")
    parser.add_argument("--index", required=True, type=Path)
    parser.add_argument("--policy", required=True, type=Path)
    parser.add_argument("--policy-sha256", required=True)
    parser.add_argument("--head", required=True)
    kinds = parser.add_subparsers(dest="operation", required=True)
    for name in ("init", "audit", "check", "draft", "append"):
        p = kinds.add_parser(name, allow_abbrev=False)
        if name in ("init", "audit"):
            continue
        p.add_argument("--target-sha", required=True)
        p.add_argument("--source-ci-run-id", type=int, required=True)
        p.add_argument("--source-ci-run-attempt", type=int, required=True)
        p.add_argument("--directory", type=Path, required=name == "check")
        if name == "check":
            continue
        p.add_argument("--action", choices=sorted(review.ACTIONS), required=True)
        p.add_argument("--signer", required=True)
        p.add_argument("--proof-sha256")
        p.add_argument("--inventory-sha256")
        p.add_argument("--ci-sha256")
        if name == "append":
            p.add_argument("--message", type=Path, required=True)
            p.add_argument("--signature", type=Path, required=True)
    flags = [token.partition("=")[0] for token in sys.argv[1:] if token.startswith("--")]
    if len(set(flags)) != len(flags):
        parser.error("Duplicate option.")
    a = parser.parse_args()
    if a.operation in ("draft", "append"):
        supplied = {key for key in ("directory", "proof_sha256", "inventory_sha256", "ci_sha256")
                    if getattr(a, key) is not None}
        required = {"directory", "ci_sha256"} if a.historical_pair else {
            "directory", "proof_sha256", "inventory_sha256"}
        if supplied != (required if a.action in review.NEEDS_EVIDENCE else set()):
            parser.error("Provide only the evidence and pins for the chosen review and action.")
    return a


def execute(a: argparse.Namespace) -> bytes:
    policy_type = HistoricalPolicy if a.historical_pair else review.Policy
    policy = policy_type.load(a.policy, a.policy_sha256)
    if a.operation == "init":
        require(a.head == review.EMPTY, "Initialization requires the empty checkpoint.")
        store = EvidenceStore.create(a.index)
    else:
        store = EvidenceStore(a.index)
    index = review.ReviewIndex(store, policy)
    if a.operation in ("init", "audit"):
        return review.encode(index.audit(a.head))
    target = Identity(a.target_sha, a.source_ci_run_id, a.source_ci_run_attempt)
    context = {**review.NO_AUTHORITY, "scope": policy.context["scope"]}
    if a.operation == "check":
        if a.historical_pair:
            projection = project(index, a.head, a.directory, target)
            return review.encode({**context, "head": a.head, "review_matched": True,
                                  "projection": projection})
        verified = index.resolve(a.head, a.directory, target)
        return review.encode({**context, "head": a.head, "review_matched": True,
                              "subject": review.subject_for(verified)})
    binding = None
    if a.action in review.NEEDS_EVIDENCE:
        if a.historical_pair:
            binding = load_pair(a.directory, target, a.ci_sha256)
        else:
            binding = load_original(a.directory, target, proof_sha256=a.proof_sha256,
                                    inventory_sha256=a.inventory_sha256)
    if a.operation == "draft":
        return index.draft(a.head, target, a.action, a.signer, binding=binding)
    raw = review.read_input(a.message)
    entry = document(raw)
    match(entry, {"action": a.action, "signer": a.signer}, "requested decision")
    require(type(entry.get("subject")) is dict, "Missing review subject.")
    match(entry["subject"], {"source_sha": target.sha, "run_id": target.run,
                             "attempt": target.attempt}, "requested identity")
    head = index.append(a.head, raw, review.read_input(a.signature, 4096), binding=binding)
    return review.encode({**context, "head": head, "previous_sha256": a.head, "action": a.action})


def main() -> int:
    os.umask(0o077)
    try:
        sys.stdout.buffer.write(execute(parse()))
        return 0
    except EvidenceError as exc:
        print(f"Offline review rejected. {exc}", file=sys.stderr)
    except (OSError, TypeError, KeyError, ValueError, RuntimeError, subprocess.SubprocessError):
        print("Offline review rejected. Check local inputs.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
