"""Signed review history for offline test archives. No deployment permissions."""

from __future__ import annotations

import os
import re
import stat
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import ClassVar, Mapping, Protocol

from deployment_evidence import MANIFEST, RECEIPT, EvidenceError, Identity, digest, document, match, require
from deployment_run_evidence import APPROVED_WORKFLOW_ID, EXPECTED_REPOSITORY_ID
from deployment_vault import EMPTY, encode
from evidence_store import MAX_RECORD, EvidenceStore
from review_signatures import NAMESPACE, validate_signers, verify_signature
from rollback_evidence import Binding, load_original
from verify_deployment_evidence import REPOSITORY

SCOPE = "offline-test"
DAY = 86400
SIGNING_WINDOW = 900
INTAKE = {"submit", "resubmit"}
NEEDS_EVIDENCE = INTAKE | {"approve", "renew"}
ACTIONS = NEEDS_EVIDENCE | {"reject", "revoke"}
CONTEXT = {"schema_version": 1, "scope": SCOPE, "repository": REPOSITORY}
NO_AUTHORITY = {"deployment_authorized": False, "rollback_authorized": False,
                "online_checks_performed": False, "production_approved": False}


def now() -> int:
    return int(time.time())


def read_input(path: Path, limit: int = MAX_RECORD) -> bytes:
    try:
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
            info = os.fstat(stream.fileno())
            require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= limit, "Invalid review file.")
            raw = stream.read(limit + 1)
            require(len(raw) == info.st_size, "Changed review file.")
            return raw
    except OSError:
        raise EvidenceError("Cannot read review input.") from None


def _json(raw: bytes, *, canonical: bool = True) -> dict:
    require(type(raw) is bytes and 0 < len(raw) <= MAX_RECORD, "Invalid review input.")
    try:
        obj = document(raw)
        require(not canonical or encode(obj) == raw, "Noncanonical review JSON.")
        return obj
    except (RecursionError, ValueError, TypeError):
        raise EvidenceError("Malformed review data.") from None


class ReviewedEvidence(Protocol):
    @property
    def identity(self) -> Identity: ...


@dataclass(frozen=True)
class Policy:
    pin: str
    signers: Mapping[str, tuple[str, str]]
    context: ClassVar[dict] = CONTEXT

    @staticmethod
    def describe(binding: ReviewedEvidence | None) -> dict:
        require(isinstance(binding, Binding), "Missing original archive.")
        return subject_for(binding)

    @staticmethod
    def validate(subject: dict) -> Identity:
        return _validate_subject(subject)

    @classmethod
    def load(cls, path: Path, expected_pin: str) -> Policy:
        raw = read_input(path)
        require(digest(raw) == expected_pin, "Unexpected review policy.")
        data = _json(raw, canonical=False)
        entries = data.get("signers")
        match(data, {**cls.context, "signers": entries}, "review policy", exact=True)
        require(type(entries) is dict and 2 <= len(entries) <= 32, "Invalid signer count.")
        signers = {}
        for name, entry in entries.items():
            require(type(entry) is dict and set(entry) == {"role", "key"}
                    and entry["role"] in ("intake", "reviewer"), "Invalid review role.")
            signers[name] = (entry["role"], entry["key"])
        require({r for r, _ in signers.values()} == {"intake", "reviewer"},
                "Separate intake and reviewer required.")
        validate_signers({name: key for name, (_, key) in signers.items()})
        return cls(expected_pin, MappingProxyType(signers))


def _hex(value: object, size: int = 64) -> bool:
    return (type(value) is str and len(value) == size
            and bool(re.fullmatch("[0-9a-f]+", value)))


def _identity(subject: dict) -> Identity:
    require(type(subject) is dict and _hex(subject.get("source_sha"), 40), "Invalid review target.")
    return Identity(subject["source_sha"], subject.get("run_id"), subject.get("attempt"))


def _source(identity: Identity) -> dict:
    return {
        "repository_id": EXPECTED_REPOSITORY_ID, "workflow_id": APPROVED_WORKFLOW_ID,
        "kind": "original-v1", "source_sha": identity.sha, "run_id": identity.run,
        "attempt": identity.attempt, "preparation_run_id": identity.run,
        "preparation_attempt": identity.attempt,
    }


def subject_for(binding: Binding) -> dict:
    """Only call on the result of the original five-object verifier."""
    require(isinstance(binding, Binding), "Missing original archive.")
    receipt = binding.release_metadata[RECEIPT]
    require(digest(receipt) == binding.candidate_receipt_sha256
            and digest(binding.release_metadata[MANIFEST]) == binding.manifest_sha256,
            "Candidate metadata mismatch.")
    return {
        **_source(binding.identity), "tree_sha": binding.tree_sha,
        "proof_sha256": binding.proof_sha256, "inventory_sha256": binding.inventory_sha256,
        "candidate_receipt_sha256": binding.candidate_receipt_sha256,
        "manifest_sha256": binding.manifest_sha256, "package_sha256": document(receipt)["package_sha256"],
        "image_digests": dict(binding.image_digests), "tracked_files": binding.tracked_files,
    }


def _validate_subject(subject: dict) -> Identity:
    identity = _identity(subject)
    source = _source(identity)
    pins = {"proof_sha256", "inventory_sha256", "candidate_receipt_sha256",
            "manifest_sha256", "package_sha256"}
    match(subject, source, "original preparation")
    require(set(subject) == source.keys() | pins | {"image_digests", "tree_sha", "tracked_files"}
            and all(_hex(subject[k]) for k in pins) and _hex(subject["tree_sha"], 40)
            and type(subject["tracked_files"]) is int and 0 < subject["tracked_files"] <= 10000,
            "Invalid review subject.")
    images = subject["image_digests"]
    require(type(images) is dict and set(images) == {"frontend", "backend", "nginx"}
            and all(type(v) is str and re.fullmatch("sha256:[0-9a-f]{64}", v)
                    for v in images.values()), "Invalid reviewed images.")
    return identity


@dataclass
class _History:
    head: str = EMPTY
    count: int = 0
    last_time: int = 0
    latest: dict[Identity, dict] = field(default_factory=dict)
    digests: list[str] = field(default_factory=list)

    def check(self, policy: Policy, entry: dict, at: int) -> Identity:
        action, signer = entry.get("action"), entry.get("signer")
        issued = entry.get("issued_at")
        require(type(action) is str and action in ACTIONS and type(signer) is str
                and signer in policy.signers, "Unknown action or signer.")
        require(policy.signers[signer][0] == ("intake" if action in INTAKE else "reviewer"),
                "Signer not authorized for this decision.")
        require(type(issued) is int and 0 < issued <= at and issued >= self.last_time,
                "Invalid review time.")
        subject = entry.get("subject")
        identity = policy.validate(subject)
        match(entry, {
            **policy.context, "namespace": NAMESPACE, "policy_sha256": policy.pin,
            "sequence": self.count + 1, "previous_sha256": self.head,
            "action": action, "signer": signer, "subject": subject, "issued_at": issued,
            "expires_at": issued + DAY if action in NEEDS_EVIDENCE else None,
        }, "review event", exact=True)
        last = self.latest.get(identity)
        if action == "submit":
            require(not any(i.sha == identity.sha or (i.run, i.attempt) == (identity.run, identity.attempt)
                            for i in self.latest), "Duplicate or conflicting preparation.")
        else:
            require(last is not None and last["subject"] == subject, "Unknown or changed submission.")
            if action in ("approve", "reject", "resubmit"):
                require(last["action"] in INTAKE, "No pending intake.")
                if action == "resubmit":
                    require(issued >= last["expires_at"], "Intake has not expired.")
                if action == "approve":
                    require(issued < last["expires_at"], "Intake expired.")
            else:
                require(last["action"] in ("approve", "renew"), "No review to renew or revoke.")
        return identity

    def record(self, policy: Policy, message: bytes, signature: bytes, at: int) -> bytes:
        entry = _json(message)
        identity = self.check(policy, entry, at)
        signer = entry["signer"]
        verify_signature(signer, policy.signers[signer][1], message, signature)
        raw = encode({"decision": entry, "signature": signature.decode("ascii")})
        self.count += 1
        self.head = digest(raw)
        self.digests.append(self.head)
        self.last_time = entry["issued_at"]
        self.latest[identity] = entry
        return raw


class ReviewIndex:
    """The caller must obtain the latest head independently of this directory."""

    def __init__(self, store: EvidenceStore, policy: Policy):
        self.store = store
        self.policy = policy

    def _read(self, head: str) -> _History:
        require(_hex(head), "Missing independent review checkpoint.")
        state = _History()
        at = now()
        for raw in self.store.entries():
            obj = _json(raw)
            require(set(obj) == {"decision", "signature"} and type(obj["decision"]) is dict
                    and type(obj["signature"]) is str and obj["signature"].isascii(),
                    "Invalid signed envelope.")
            state.record(self.policy, encode(obj["decision"]), obj["signature"].encode("ascii"), at)
        require(state.head == head, "Stale or inconsistent review checkpoint.")
        return state

    def draft(self, head: str, identity: Identity, action: str, signer: str,
              *, binding: ReviewedEvidence | None = None) -> bytes:
        with self.store.locked(write=False):
            state = self._read(head)
            if action in NEEDS_EVIDENCE:
                subject = self.policy.describe(binding)
                require(_identity(subject) == identity, "Unexpected review identity.")
            else:
                require(binding is None and identity in state.latest, "Unknown decision target.")
                subject = state.latest[identity]["subject"]
            issued = now()
            entry = {
                **self.policy.context, "namespace": NAMESPACE, "policy_sha256": self.policy.pin,
                "sequence": state.count + 1, "previous_sha256": head, "subject": subject,
                "action": action, "signer": signer, "issued_at": issued,
                "expires_at": issued + DAY if action in NEEDS_EVIDENCE else None,
            }
            state.check(self.policy, entry, issued)
            return encode(entry)

    def append(self, head: str, message: bytes, signature: bytes,
               *, binding: ReviewedEvidence | None = None) -> str:
        with self.store.locked(write=True):
            state = self._read(head)
            entry = _json(message)
            at = now()
            identity = state.check(self.policy, entry, at)
            deadline = entry["issued_at"] + SIGNING_WINDOW
            if entry["action"] in NEEDS_EVIDENCE:
                match(entry["subject"], self.policy.describe(binding), "reviewed bytes", exact=True)
                if entry["action"] == "approve":
                    deadline = min(deadline, state.latest[identity]["expires_at"])
            else:
                require(binding is None, "Unexpected evidence for a negative decision.")
            require(at < deadline, "Draft or intake expired.")
            raw = state.record(self.policy, message, signature, at)
            # Verification runs a local process. Check again immediately before publication.
            require(at <= now() < deadline, "Draft or intake expired or time changed.")
            self.store.append(state.count, raw)
            return state.head

    def audit(self, head: str) -> dict:
        state = self._read(head)
        at = now()
        return {**NO_AUTHORITY, "scope": self.policy.context["scope"], "head": head, "records": state.count,
                "decisions": [entry["action"] for entry in state.latest.values()],
                "latest": [
                    {"source_sha": key.sha, "run_id": key.run, "attempt": key.attempt,
                     "sequence": entry["sequence"], "action": entry["action"],
                     "expires_at": entry["expires_at"],
                     "expired": entry["expires_at"] is not None and at >= entry["expires_at"]}
                    for key, entry in state.latest.items()
                ]}

    def approved(self, head: str, identity: Identity) -> dict:
        with self.store.locked(write=False):
            state = self._read(head)
            entry = state.latest.get(identity)
            require(entry is not None and entry["action"] in ("approve", "renew"),
                    "No current independent approval.")
            require(now() < entry["expires_at"], "Review has expired.")
            return entry["subject"]

    def resolve(self, head: str, directory: Path, identity: Identity) -> Binding:
        """Load digests only from the signed review, then verify the actual local bytes."""
        require(type(self.policy) is Policy, "Expected an original archive review policy.")
        with self.store.locked(write=False):
            approved = self.approved(head, identity)
            result = load_original(directory, identity, proof_sha256=approved["proof_sha256"],
                                   inventory_sha256=approved["inventory_sha256"])
            match(subject_for(result), approved, "archived release and review", exact=True)
            require(self.approved(head, identity) == approved, "Review changed during verification.")
            return result

    @contextmanager
    def lease(self, head: str, binding: ReviewedEvidence) -> Iterator[Callable[[], None]]:
        """Hold the local history stable for a short, subprocess-free simulation."""
        with self.store.locked(write=False):
            state = self._read(head)
            entry = state.latest.get(binding.identity)
            require(entry is not None and entry["action"] in ("approve", "renew"),
                    "No current independent approval.")
            match(self.policy.describe(binding), entry["subject"], "reviewed release", exact=True)
            last_check = state.last_time

            def recheck() -> None:
                nonlocal last_check
                require([digest(raw) for raw in self.store.entries()] == state.digests,
                        "Review records changed during rehearsal.")
                current = now()
                require(last_check <= current < entry["expires_at"], "Review has expired or time changed.")
                last_check = current

            recheck()
            yield recheck
            recheck()
