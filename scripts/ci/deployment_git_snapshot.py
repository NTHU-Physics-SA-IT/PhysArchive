"""Keep one exact Git commit and its source tree for offline evidence readers."""

from __future__ import annotations

import re
import subprocess
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from deployment_evidence import MIB, EvidenceError, _git, require

MAX_PACK_SIZE = 96 * MIB
MAX_OBJECTS = 20_001  # One commit, up to 10,000 blobs and 10,000 trees.


def _check_sha(sha: str) -> None:
    require(type(sha) is str and re.fullmatch("[0-9a-f]{40}", sha) is not None,
            "Expected a full commit SHA.")


def _inventory(sha: str, git_root: Path | None = None) -> list[bytes]:
    # Start at the root tree, never the commit. Walking a commit could include
    # unrelated history and would require the intentionally absent parents.
    objects = _git("rev-list", "--objects", "--no-object-names",
                   sha + "^{tree}", git_root=git_root).splitlines()
    oids = [sha.encode(), *objects]
    require(2 <= len(oids) <= MAX_OBJECTS and len(set(oids)) == len(oids)
            and all(re.fullmatch(rb"[0-9a-f]{40}", oid) for oid in oids),
            "Invalid Git snapshot inventory.")
    rows = _git("cat-file", "--batch-check", data=b"\n".join(oids) + b"\n", git_root=git_root)
    blob_bytes = metadata_bytes = 0
    for i, (oid, row) in enumerate(zip(oids, rows.splitlines(), strict=True)):
        actual, kind, size = row.split()
        allowed = (b"commit",) if i == 0 else (b"tree", b"blob")
        require(actual == oid and kind in allowed and size.isdigit(),
                "Invalid Git snapshot object.")
        if kind == b"blob":
            blob_bytes += int(size)
        else:
            metadata_bytes += int(size)
    require(blob_bytes <= 64 * MIB and metadata_bytes <= 8 * MIB,
            "Expanded Git snapshot exceeds limits.")
    return oids


def _count(pack: bytes) -> int:
    require(type(pack) is bytes and 32 < len(pack) <= MAX_PACK_SIZE
            and pack[:4] == b"PACK" and int.from_bytes(pack[4:8], "big") in (2, 3),
            "Invalid Git pack size or header.")
    count = int.from_bytes(pack[8:12], "big")
    require(2 <= count <= MAX_OBJECTS, "Git pack object count outside limits.")
    return count


def pack_commit(sha: str) -> bytes:
    """Produce a self-contained pack without refs, parent history or working files."""
    _check_sha(sha)
    try:
        oids = _inventory(sha)
        pack = _git(
            "pack-objects", "--stdout", "--no-reuse-object", "--no-reuse-delta",
            "--window=0", "--threads=1", "--compression=6",
            data=b"\n".join(oids) + b"\n",
        )
        require(_count(pack) == len(oids), "Incomplete Git pack.")
        return pack
    except EvidenceError:
        raise
    except (OSError, ValueError, subprocess.SubprocessError):
        raise EvidenceError("Cannot pack the exact local Git commit.") from None


@contextmanager
def isolated_commit(pack: bytes, sha: str) -> Iterator[Path]:
    """Import an externally digest-checked pack in private bare storage for one read."""
    _check_sha(sha)
    count = _count(pack)
    try:
        folder = tempfile.TemporaryDirectory(prefix="deployment-snapshot-")
    except OSError:
        raise EvidenceError("Cannot create private Git storage.") from None
    with folder as tmp:
        try:
            root = Path(tmp).resolve()
            _git("init", "--bare", "--quiet", "--template=", "--object-format=sha1", ".",
                 git_root=root)
            # Object fsck checks pack integrity and structure without requiring
            # history. The exact tree walk below checks all required links.
            _git("index-pack", "--stdin", "--fsck-objects", "--threads=1",
                 data=pack, git_root=root)
            stored = root / "objects" / "pack" / f"pack-{pack[-20:].hex()}.pack"
            require(stored.stat().st_size == len(pack), "Unexpected trailing Git pack data.")
            # With no alternate stores, every reachable object must be in this
            # pack. Equality also excludes other commits, tags and stray blobs.
            require(len(_inventory(sha, root)) == count, "Unexpected Git pack inventory.")
        except EvidenceError:
            raise
        except (OSError, ValueError, subprocess.SubprocessError):
            raise EvidenceError("Invalid or incomplete Git snapshot.") from None
        yield root
