"""Append and verify private deployment evidence offline. No deployment authority."""

from __future__ import annotations

import argparse
import io
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import zipfile
import zlib
from datetime import datetime, timezone
from pathlib import Path

if __name__ == "__main__" and sys.flags.isolated:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from archive_deployment_evidence import single_member
from deployment_evidence import AUTHORITY, RECEIPT, MIB, ROOT, Identity, digest, document, match, require
from deployment_git_snapshot import MAX_PACK_SIZE, isolated_commit, pack_commit
from deployment_source_archive import MAX_COMPRESSED
from evidence_store import EvidenceStore
from validate_activation_authority import validate_activation_authority
from verify_deployment_evidence import REPOSITORY, verify_original

EMPTY = "0" * 64
FULL = "candidate-v1"
PARTIAL = "incomplete-pair"
MEMBERS = {
    FULL: {"proof.zip": 4*MIB, "candidate.tar.gz": MAX_COMPRESSED, "commit.pack": MAX_PACK_SIZE},
    PARTIAL: {"candidate-receipt.zip": 3*MIB, "production-image-authority.zip": 3*MIB},
}
FIELDS = {"schema_version", "repository", "sequence", "previous_sha256", "kind",
          "source_sha", "run_id", "attempt", "stored_at", "objects", "bindings"}
STAMP = "%Y-%m-%dT%H:%M:%SZ"


def encode(record: dict) -> bytes:
    return (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode()


def _valid_hash(value: object) -> bool:
    return isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value) is not None


def _read(path: Path, limit: int) -> bytes:
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= limit, "Invalid input file.")
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    require(len(raw) == info.st_size, "Input changed during read.")
    return raw


def _check_partial(data: dict, identity: Identity) -> None:
    """Retain the two transport ZIPs as a separate, permanently incomplete record."""
    receipt = single_member(data["candidate-receipt.zip"], RECEIPT, 2*MIB)
    authority = single_member(data["production-image-authority.zip"], AUTHORITY, 2*MIB)
    record = document(receipt)
    match(record, {
        "schema_version": 1, "workflow_run_id": identity.run, "workflow_run_attempt": identity.attempt,
        "source_ci_run_id": identity.run, "source_ci_run_attempt": identity.attempt,
    }, "archived pair")
    require(receipt == encode(record), "Noncanonical receipt.")
    require(re.fullmatch(
        rb"source_sha=[0-9a-f]{40}\nfrontend_digest=sha256:[0-9a-f]{64}\n"
        rb"backend_digest=sha256:[0-9a-f]{64}\n", authority
    ) is not None, "Invalid image authority.")
    for field in ("package_sha256", "release_manifest_sha256", "release_files_sha256"):
        require(_valid_hash(record.get(field)), "Invalid receipt hash.")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root/RECEIPT).write_bytes(receipt)
        (root/AUTHORITY).write_bytes(authority)
        validate_activation_authority(root/RECEIPT, root/AUTHORITY, identity.sha,
                                      identity.run, identity.attempt)


def _bindings(data: dict, kind: str) -> dict:
    # Both formats have already passed their own member allowlist and size checks.
    sources = (["proof.zip", "proof.zip"] if kind == FULL else
               ["candidate-receipt.zip", "production-image-authority.zip"])
    result = {}
    for member, source in zip((RECEIPT, AUTHORITY), sources, strict=True):
        with zipfile.ZipFile(io.BytesIO(data[source])) as z:
            result[member] = digest(z.read(member))
    return result


def _verify(data: dict, kind: str, identity: Identity) -> None:
    if kind == PARTIAL:
        _check_partial(data, identity)
        return
    with isolated_commit(data["commit.pack"], identity.sha) as bare:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            for name in ("proof.zip", "candidate.tar.gz"):
                (path/name).write_bytes(data[name])
            # Structural readback only. The caller checks every object against
            # the independently supplied chain head before relying on these bytes.
            verify_original(path/"proof.zip", digest(data["proof.zip"]), path/"candidate.tar.gz",
                            identity, git_root=bare)


def _chain(store: EvidenceStore, expected: str) -> list[dict]:
    require(_valid_hash(expected), "Expected an independent checkpoint.")
    previous = EMPTY
    seen = set()
    bindings = {}
    result = []
    for number, raw in enumerate(store.entries(), 1):
        record = document(raw)
        require(set(record) == FIELDS and raw == encode(record), "Unexpected ledger fields.")
        match(record, {"schema_version": 1, "repository": REPOSITORY,
                       "sequence": number, "previous_sha256": previous}, "ledger sequence")
        kind = record["kind"]
        identity = Identity(record["source_sha"], record["run_id"], record["attempt"])
        require(kind in MEMBERS and (kind, identity) not in seen, "Conflicting ledger identity.")
        seen.add((kind, identity))
        pair = record["bindings"]
        require(type(pair) is dict and set(pair) == {RECEIPT, AUTHORITY}
                and all(_valid_hash(v) for v in pair.values()), "Invalid candidate bindings.")
        bound = (identity.sha, pair)
        require(bindings.setdefault((identity.run, identity.attempt), bound) == bound,
                "Conflicting evidence for the same run attempt.")
        objects = record["objects"]
        require(type(objects) is dict and objects.keys() == MEMBERS[kind].keys()
                and all(_valid_hash(v) for v in objects.values()), "Invalid object inventory.")
        stamp = datetime.strptime(record["stored_at"], STAMP)
        require(stamp.strftime(STAMP) == record["stored_at"], "Invalid record time.")
        result.append(record)
        previous = digest(raw)
    require(previous == expected, "Missing, stale or altered ledger checkpoint.")
    return result


def _load(store: EvidenceStore, record: dict) -> dict[str, bytes]:
    data = {name: store.get(record["objects"][name], limit)
            for name, limit in MEMBERS[record["kind"]].items()}
    _verify(data, record["kind"], Identity(record["source_sha"], record["run_id"], record["attempt"]))
    require(_bindings(data, record["kind"]) == record["bindings"], "Receipt or image mismatch.")
    return data


def _summary(records: list[dict]) -> dict:
    return {"head": digest(encode(records[-1])) if records else EMPTY, "count": len(records),
            "originals": sum(r["kind"] == FULL for r in records),
            "incomplete": sum(r["kind"] == PARTIAL for r in records),
            "deployment_authorized": False, "rollback_authorized": False,
            "online_checks_performed": False, "approval_issued": False}


def deposit(store: EvidenceStore, head: str, identity: Identity,
            kind: str, paths: dict[str, Path], pins: dict[str, str]) -> dict:
    """Publish data first, then commit a single new record under an exclusive lock."""
    require(kind in MEMBERS and set(paths) == MEMBERS[kind].keys() - {"commit.pack"},
            "Wrong evidence inputs.")
    required_pins = {"proof.zip"} if kind == FULL else set(paths)
    require(set(pins) == required_pins, "Missing external digest.")
    data = {name: _read(path, MEMBERS[kind][name]) for name, path in paths.items()}
    hashes = {name: digest(content) for name, content in data.items()}
    require(all(hashes[name] == pin for name, pin in pins.items()), "Input digest mismatch.")
    with store.locked(write=True):
        ledger = _chain(store, head)
        # Authenticate existing records before extending a broken archive.
        retry = None
        companion = None
        for record in ledger:
            _load(store, record)
            if (record["run_id"], record["attempt"]) == (identity.run, identity.attempt):
                require(record["source_sha"] == identity.sha, "Conflicting run SHA.")
                companion = record
            if (record["kind"], record["source_sha"], record["run_id"], record["attempt"]) == (
                kind, identity.sha, identity.run, identity.attempt
            ):
                require(all(record["objects"][n] == h for n, h in hashes.items()),
                        "Different bytes already archived for this identity.")
                retry = record["sequence"]
        if retry is not None:
            return _summary(ledger) | {"status": "already-stored", "sequence": retry}
        if kind == FULL:
            data["commit.pack"] = pack_commit(identity.sha)
        _verify(data, kind, identity)
        bindings = _bindings(data, kind)
        require(companion is None or companion["bindings"] == bindings,
                "Conflicting receipt or image for this run attempt.")
        number = len(ledger)+1
        record = {
            "schema_version": 1, "repository": REPOSITORY, "kind": kind,
            "source_sha": identity.sha, "run_id": identity.run, "attempt": identity.attempt,
            "sequence": number, "previous_sha256": head,
            "stored_at": datetime.now(timezone.utc).strftime(STAMP),
            "bindings": bindings, "objects": {name: store.put(raw) for name, raw in data.items()},
        }
        _load(store, record)
        store.append(number, encode(record))
        records = _chain(store, digest(encode(record)))
        return _summary(records) | {"status": "stored", "sequence": number}


def audit(store: EvidenceStore, head: str) -> dict:
    with store.locked(write=False):
        ledger = _chain(store, head)
        for record in ledger:
            _load(store, record)
        return _summary(ledger) | {"status": "readback-complete"}


def inspect_pending(store: EvidenceStore, head: str) -> dict:
    """Diagnose one interrupted append. Never advance the caller's checkpoint."""
    with store.locked(write=False):
        tail = next(reversed(list(store.entries())), None)
        require(tail is not None, "No pending entry.")
        records = _chain(store, digest(tail))
        last = records[-1]
        require(last["previous_sha256"] == head, "Expected exactly one unconfirmed record.")
        for record in records:
            _load(store, record)
        return {"status": "requires-independent-review", "unconfirmed_head": digest(tail),
                "last_record": last, "approval_issued": False, "deployment_authorized": False,
                "rollback_authorized": False, "online_checks_performed": False}


def replicate(store: EvidenceStore, head: str, target: EvidenceStore, target_head: str) -> dict:
    """Only append the authenticated suffix to a separately initialized vault."""
    require(not store.root.samefile(target.root)
            and not store.root.is_relative_to(target.root)
            and not target.root.is_relative_to(store.root), "Use distinct stores.")
    # Acquire locks in the same order for copies in either direction.
    first, second = sorted((store, target), key=lambda item: item.root)
    with first.locked(write=first is target), second.locked(write=second is target):
        source = _chain(store, head)
        prefix = _chain(target, target_head)
        require(prefix == source[:len(prefix)], "Replica ledger diverged.")
        for record in prefix:
            _load(target, record)
        for record in source:
            data = _load(store, record)
            if record["sequence"] <= len(prefix):
                continue
            for name, blob in data.items():
                require(target.put(blob) == record["objects"][name], "Replica write mismatch.")
            _load(target, record)
            target.append(record["sequence"], encode(record))
        return _summary(_chain(target, head)) | {"status": "replica-verified"}


def restore(store: EvidenceStore, head: str, sequence: int, destination: Path) -> dict:
    with store.locked(write=False):
        ledger = _chain(store, head)
        require(type(sequence) is int and 1 <= sequence <= len(ledger), "Unknown sequence.")
        selected = ledger[sequence-1]
        data = _load(store, selected)
        target = destination.resolve()
        for forbidden in (ROOT, store.root):
            require(not target.is_relative_to(forbidden.resolve()), "Unsafe restore location.")
        destination.mkdir(mode=0o700, exist_ok=False)
        for name, content in data.items():
            path = destination/name
            with path.open("xb") as stream:
                stream.write(content)
            path.chmod(0o400)
            require(digest(_read(path, MEMBERS[selected["kind"]][name])) == selected["objects"][name],
                    "Restore readback mismatch.")
        return _summary(ledger) | {"status": "restored", "sequence": sequence,
                                   "kind": selected["kind"], "source_sha": selected["source_sha"]}


def main() -> int:
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--store", type=Path, required=True)
    actions = parser.add_subparsers(dest="action", required=True)
    actions.add_parser("init")
    for name in ("audit", "inspect-pending", "restore", "replicate", "deposit", "preserve-pair"):
        sub = actions.add_parser(name, allow_abbrev=False)
        sub.add_argument("--head", required=True)
        if name == "restore":
            sub.add_argument("--sequence", type=int, required=True)
            sub.add_argument("--destination", type=Path, required=True)
        if name == "replicate":
            sub.add_argument("--target", type=Path, required=True)
            sub.add_argument("--target-head", required=True)
        if name in ("deposit", "preserve-pair"):
            sub.add_argument("--release-sha", required=True)
            sub.add_argument("--run-id", type=int, required=True)
            sub.add_argument("--attempt", type=int, required=True)
        if name == "deposit":
            sub.add_argument("--proof", type=Path, required=True)
            sub.add_argument("--archive", type=Path, required=True)
            sub.add_argument("--expected-sha256", required=True)
        if name == "preserve-pair":
            for field in ("receipt", "authority"):
                sub.add_argument("--"+field, type=Path, required=True)
                sub.add_argument("--"+field+"-sha256", required=True)
    args = parser.parse_args()
    try:
        if args.action == "init":
            result = audit(EvidenceStore.create(args.store), EMPTY)
        else:
            store = EvidenceStore(args.store)
            if args.action == "audit":
                result = audit(store, args.head)
            elif args.action == "inspect-pending":
                result = inspect_pending(store, args.head)
            elif args.action == "restore":
                result = restore(store, args.head, args.sequence, args.destination)
            elif args.action == "replicate":
                result = replicate(store, args.head, EvidenceStore(args.target), args.target_head)
            else:
                identity = Identity(args.release_sha, args.run_id, args.attempt)
                if args.action == "deposit":
                    result = deposit(store, args.head, identity, FULL,
                                     {"proof.zip": args.proof, "candidate.tar.gz": args.archive},
                                     {"proof.zip": args.expected_sha256})
                else:
                    result = deposit(store, args.head, identity, PARTIAL, {
                        "candidate-receipt.zip": args.receipt,
                        "production-image-authority.zip": args.authority,
                    }, {"candidate-receipt.zip": args.receipt_sha256,
                        "production-image-authority.zip": args.authority_sha256})
        print(json.dumps(result, sort_keys=True))
        return 0
    except (OSError, ValueError, TypeError, KeyError, RuntimeError, OverflowError, EOFError,
            subprocess.SubprocessError, zipfile.BadZipFile, zlib.error):
        print("Evidence operation rejected. Check inputs, permissions and checkpoint.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
