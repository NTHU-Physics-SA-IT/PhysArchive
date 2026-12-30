#!/usr/bin/env python3
"""Check archived deployment evidence offline. Success grants no deployment authority."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import zipfile
import zlib
from pathlib import Path

if __name__ == "__main__" and sys.flags.isolated:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from classify_ci_mode import APPROVED_WORKFLOW_ID, APPROVED_WORKFLOW_PATH, REQUIRED_SOURCE_JOBS
from deployment_evidence import (
    AUTHORITY, CANDIDATE, LIST, MANIFEST, RECEIPT, EvidenceError, Identity, SourceTree,
    digest, document, match, read_bundle, require, source_tree, verify_candidate,
)
from deployment_reconstruction import verify_reconstruction
from deployment_source_archive import verify_source_archive
from validate_candidate_receipt import ReceiptError
from validate_candidate_source_run import REQUIRED_SUCCESSFUL_JOBS

REPOSITORY = "NTHU-Physics-SA-IT/PhysArchive"
PREPARATION = ".github/workflows/deploy.yml"
JOBS = REQUIRED_SOURCE_JOBS | REQUIRED_SUCCESSFUL_JOBS | {
    "Prepare immutable production candidate / prepare"
}
ORIGINAL = CANDIDATE | {
    "provenance.json", "ci-evidence.json", "workflow-evidence.json", "SHA256SUMS"
}


def verify_run_projection(ci: dict, workflow: dict, identity: Identity, git: SourceTree) -> None:
    """Check the exact Main Full and workflow records, without conferring provenance."""
    source = {
        "schema_version": 1, "repository": REPOSITORY, "source_sha": identity.sha,
        "tree_sha": git.tree_sha, "source_ci_run_id": identity.run,
        "source_ci_run_attempt": identity.attempt,
    }
    match(ci, {
        **source, "event": "push", "ref": "refs/heads/main", "mode": "full",
        "status": "completed", "conclusion": "success",
        "jobs": {name: "success" for name in JOBS},
    }, "Main Full evidence", exact=True)
    match(workflow, {
        **source, "workflow_id": APPROVED_WORKFLOW_ID, "workflow_path": APPROVED_WORKFLOW_PATH,
        "workflow_revision": git.objects[APPROVED_WORKFLOW_PATH],
        "workflow_sha256": git.hashes[APPROVED_WORKFLOW_PATH],
        "preparation_path": PREPARATION, "preparation_sha256": git.hashes[PREPARATION],
    }, "workflow evidence", exact=True)


def verify_original(
    bundle: Path, pin: str, archive: Path, identity: Identity, *, git_root: Path | None = None,
) -> dict:
    files = read_bundle(bundle, pin)
    require(set(files) == ORIGINAL, "Unexpected original evidence inventory.")
    sha = identity.sha
    git = source_tree(sha, git_root=git_root)
    tree, tracked = git.tree_sha, git.hashes
    candidate = verify_candidate(files, identity, tracked)
    candidate_digest = digest(files[RECEIPT])
    source = {
        "schema_version": 1, "repository": REPOSITORY, "source_sha": sha,
        "tree_sha": tree, "source_ci_run_id": identity.run,
        "source_ci_run_attempt": identity.attempt,
    }
    match(document(files["provenance.json"]), {
        **source, "kind": "original", "image_authority_sha256": digest(files[AUTHORITY]),
        "candidate_receipt_sha256": candidate_digest,
        "release_manifest_sha256": digest(files[MANIFEST]),
        "source_archive_sha256": candidate["package_sha256"],
    }, "original provenance", exact=True)
    verify_run_projection(document(files["ci-evidence.json"]),
                          document(files["workflow-evidence.json"]), identity, git)
    try:
        verify_source_archive(archive, candidate["package_sha256"], git, sha, files[LIST])
    except ValueError as exc:
        raise EvidenceError("Original source archive verification failed.") from exc
    return {
        "status": "verified-against-supplied-pin", "bundle_sha256": pin,
        "candidate_receipt_sha256": candidate_digest,
        "manifest_sha256": digest(files[MANIFEST]), "tracked_files": len(tracked),
        "tree_sha": tree, "original_archive_verified": True,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--mode", required=True, choices=("original", "reconstructed"))
    parser.add_argument("--bundle", required=True, type=Path)
    parser.add_argument("--release-sha", required=True)
    parser.add_argument("--source-ci-run-id", type=int, required=True)
    parser.add_argument("--source-ci-run-attempt", type=int, required=True)
    parser.add_argument("--expected-sha256", help="Independent original ZIP pin")
    parser.add_argument("--source-archive", type=Path, help="Exact original candidate.tar.gz")
    parser.add_argument("--host-snapshot", type=Path, help="Pinned historical snapshot ZIP")
    tokens = sys.argv[1:] if argv is None else argv
    flags = [token.partition("=")[0] for token in tokens if token.startswith("--")]
    if len(flags) != len(set(flags)):
        parser.error("Specify each option exactly once.")
    args = parser.parse_args(tokens)
    try:
        identity = Identity(args.release_sha, args.source_ci_run_id, args.source_ci_run_attempt)
        if args.mode == "original":
            require(bool(args.expected_sha256) and args.source_archive is not None
                    and args.host_snapshot is None, "Original requires only a pin and source archive.")
            result = verify_original(args.bundle, args.expected_sha256, args.source_archive, identity)
        else:
            require(args.host_snapshot is not None and args.expected_sha256 is None
                    and args.source_archive is None, "Reconstruction requires only the host snapshot.")
            result = verify_reconstruction(args.bundle, args.host_snapshot, identity)
    except (EvidenceError, ReceiptError) as exc:
        print(f"Evidence rejected. {exc}", file=sys.stderr)
        return 1
    except subprocess.SubprocessError:
        print("Evidence rejected. Check local Git objects.", file=sys.stderr)
        return 1
    except (OSError, ValueError, TypeError, KeyError, OverflowError,
            zipfile.BadZipFile, zlib.error, RuntimeError, EOFError):
        print("Evidence rejected. Missing, unsupported or malformed input.", file=sys.stderr)
        return 1
    print(json.dumps({
        **result, "mode": args.mode, "release_sha": identity.sha,
        "source_ci_run_id": identity.run, "source_ci_run_attempt": identity.attempt,
        "deployment_authorized": False, "online_checks_performed": False,
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
