"""Verify detached OpenSSH signatures against separately pinned keys."""

from __future__ import annotations

import base64
import os
import re
import subprocess
import tempfile
from pathlib import Path

from deployment_evidence import EvidenceError, require
from evidence_store import MAX_RECORD

NAMESPACE = "physarchive-offline-review-v1"
HISTORICAL_NAMESPACE = "physarchive-production-historical-rollback-v1"
_ARMOR = re.compile(
    rb"-----BEGIN SSH SIGNATURE-----\n(?:[A-Za-z0-9+/=]{1,76}\n)+-----END SSH SIGNATURE-----\n?"
)


def validate_signers(signers: dict[str, str]) -> None:
    """Allow only literal principals and canonical, distinct bare Ed25519 public keys."""
    require(type(signers) is dict and bool(signers), "Missing offline review signers.")
    seen = set()
    for signer, key in signers.items():
        require(type(signer) is str and re.fullmatch("[a-z][a-z0-9-]{0,39}", signer),
                "Invalid offline review principal.")
        require(type(key) is str and re.fullmatch("ssh-ed25519 [A-Za-z0-9+/]{68}", key),
                "Expected one Ed25519 public key without a comment.")
        # SSH strings: 11-byte algorithm name, 32-byte public key. Exactly 51 bytes.
        blob = base64.b64decode(key.split(" ")[1], validate=True)
        require(blob.startswith(b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"),
                "Invalid Ed25519 public key encoding.")
        require(blob not in seen, "Review identities must use distinct keys.")
        seen.add(blob)


def _write(path: Path, data: bytes) -> None:
    with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as stream:
        stream.write(data)


def verify_signature(signer: str, public_key: str, message: bytes, signature: bytes) -> None:
    """Offline review signatures must never authorize a live operation."""
    _verify(signer, public_key, message, signature, NAMESPACE)


def verify_historical_signature(signer: str, public_key: str, message: bytes, signature: bytes) -> None:
    _verify(signer, public_key, message, signature, HISTORICAL_NAMESPACE)


def _verify(signer: str, public_key: str, message: bytes, signature: bytes, namespace: str) -> None:
    require(type(signer) is str, "Invalid offline review principal.")
    validate_signers({signer: public_key})
    require(type(message) is bytes and 0 < len(message) <= MAX_RECORD, "Invalid review message.")
    require(type(signature) is bytes and 0 < len(signature) <= 4096 and _ARMOR.fullmatch(signature),
            "Expected a single armored OpenSSH signature.")
    try:
        with tempfile.TemporaryDirectory(prefix="review-verify-") as tmp:
            root = Path(tmp)
            _write(root / "allowed", f"{signer} {public_key}\n".encode("ascii"))
            _write(root / "signature", signature)
            result = subprocess.run(
                ["/usr/bin/ssh-keygen", "-Y", "verify", "-I", signer, "-n", namespace,
                 "-f", "allowed", "-s", "signature"],
                cwd=root, env={}, input=message, timeout=10,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
    except (OSError, subprocess.SubprocessError):
        raise EvidenceError("Offline signature verifier unavailable.") from None
    require(result.returncode == 0, "Offline review signature rejected."
            if namespace == NAMESPACE else "Historical operator signature rejected.")
