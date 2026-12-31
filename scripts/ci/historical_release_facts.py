"""Compare both reproduced archives offline. These facts grant no release authority."""

from __future__ import annotations

import argparse
import os
import stat
import subprocess
import sys
import tempfile
import zipfile
import zlib
from pathlib import Path

if __name__ == "__main__" and sys.flags.isolated:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

import historical_rollback as history
from deployment_evidence import (
    LIST, MANIFEST, MIB, RECEIPT, SOURCE, EvidenceError, Identity, digest, document, match,
    read_bundle, require, source_tree,
)
from deployment_reconstruction import CAPTURE, HOST_PIN, HOST_ROOT, RECOVERY_PIN
from deployment_source_archive import MAX_COMPRESSED, verify_source_archive
from deployment_vault import encode

PINS = {
    "snapshot.zip": HOST_PIN,
    "recovery.zip": RECOVERY_PIN,
    "historical-ci.json": "6f33b9d1cb6ead71b767bac040ebdb5ff57b6ca1f48d7c0fb20d17df2b56c592",
}


def _copy(source: Path, destination: Path, expected: str, limit: int, *, parent: int | None = None) -> None:
    """Read one bounded regular file once. Only reopen authenticated temporary copies."""
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
    with os.fdopen(os.open(source, flags, dir_fd=parent), "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and 0 < info.st_size <= limit,
                "Invalid historical input.")
        data = stream.read(limit + 1)
        require(len(data) == info.st_size and digest(data) == expected, "Historical input mismatch.")
    destination.write_bytes(data)


def _release(host: dict[str, bytes], subject: dict, identity: Identity, package: Path, root: Path) -> dict:
    sha = identity.sha
    role, activation, _ = CAPTURE[sha]
    prefix = f"opt/pastexam-releases/{sha}/"
    candidate = host[prefix + RECEIPT]
    receipt = document(candidate)
    request = f"activation-{activation}"
    activation_digest = digest(host[HOST_ROOT + f"receipts/{request}.json"])
    match(subject, {
        role + "_candidate_sha256": digest(candidate),
        role + "_receipt_sha256": activation_digest,
    }, "verified capture")
    pin = receipt["package_sha256"]
    archive = root / (sha + ".tar.gz")
    _copy(package, archive, pin, MAX_COMPRESSED)
    markers = verify_source_archive(archive, pin, source_tree(sha), sha, host[prefix + LIST])
    require(markers == {name: host[prefix + name] for name in (SOURCE, LIST)},
            "Reproduced archive markers differ from the captured release.")
    return {
        "target_sha": sha, "source_ci_run_id": identity.run, "source_ci_run_attempt": identity.attempt,
        "database_revision": subject["database_revision"], "manifest_sha256": digest(host[prefix + MANIFEST]),
        "candidate_receipt_sha256": digest(candidate), "package_sha256": pin,
        "image_digests": receipt["image_digests"], "activation_request_id": request,
        "activation_receipt_sha256": activation_digest,
        "original_ci_artifacts_available": False, "original_archive_verified": False,
    }


def build_facts(directory: Path, current_package: Path, previous_package: Path) -> dict[str, dict]:
    """Hash the canonical, LF-terminated JSON map of five logical names to SHA-256.

    The names are the three fixed capture names and each full commit ID followed
    by .tar.gz. The common commitment excludes caller paths and ordering.
    """
    try:
        with tempfile.TemporaryDirectory(prefix="historical-facts-") as tmp:
            root = Path(tmp)
            capture = root / "capture"
            capture.mkdir(mode=0o700)
            fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                require(set(os.listdir(fd)) == set(PINS), "Expected exactly three historical inputs.")
                for name, pin in PINS.items():
                    limit = 65536 if name.endswith(".json") else 4 * MIB
                    _copy(Path(name), capture / name, pin, limit, parent=fd)
            finally:
                os.close(fd)
            # load_pair checks the Main Full observations and calls verify_reconstruction
            # for both identities, including the distinct activation attempts.
            pair = history.load_pair(capture, history.TARGET, PINS["historical-ci.json"])
            subject = document(pair.record)
            host = read_bundle(capture / "snapshot.zip", PINS["snapshot.zip"], snapshot=True)
            packages = ((history.ACTIVE, current_package), (history.TARGET, previous_package))
            facts = {identity.sha: _release(host, subject, identity, package, root)
                     for identity, package in packages}
        pins = PINS | {sha + ".tar.gz": row["package_sha256"] for sha, row in facts.items()}
        evidence = digest(encode(pins))
        return {sha: {**row, "evidence_sha256": evidence} for sha, row in facts.items()}
    except (KeyError, ValueError, RuntimeError, OSError, EOFError, TypeError,
            subprocess.SubprocessError, zipfile.BadZipFile, zlib.error):
        raise EvidenceError("Cannot verify both historical releases.") from None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("directory", type=Path)
    parser.add_argument("current_package", type=Path)
    parser.add_argument("previous_package", type=Path)
    args = parser.parse_args()
    try:
        facts = build_facts(args.directory, args.current_package, args.previous_package)
    except EvidenceError as exc:
        print(exc, file=sys.stderr)
        return 1
    sys.stdout.buffer.write(encode(facts))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
