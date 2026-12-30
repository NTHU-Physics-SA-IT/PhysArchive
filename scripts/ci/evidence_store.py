"""Private Unix storage for append-only records and content-addressed objects.

Locks coordinate cooperating local clients. The filesystem owner or root can
still replace or remove data. This store supplies no independent trust anchor.
"""

from __future__ import annotations

import fcntl
import os
import re
import secrets
import stat
import sys
import threading
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from pathlib import Path

from deployment_evidence import ROOT, EvidenceError, digest as sha256, require

MAX_RECORD = 64 * 1024
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


@contextmanager
def _storage_errors() -> Iterator[None]:
    try:
        yield
    except EvidenceError:
        raise
    except (OSError, TypeError, ValueError, OverflowError):
        raise EvidenceError("Cannot access the private evidence store.") from None


def _location(root: Path) -> Path:
    """Exclude the checkout, aliases to it and redirection through symlinks."""
    path = Path(root).absolute()
    # macOS exposes the system temporary directory through /var or /tmp.
    if sys.platform == "darwin" and path.parts[1:2] in (("var",), ("tmp",)):
        alias = Path("/", path.parts[1])
        if alias.resolve(strict=True) == Path("/private") / alias.name:
            path = Path("/private") / path.relative_to("/")
    require(path.name not in ("", ".."), "Invalid store location.")
    try:
        parent = path.parent.resolve(strict=True)
    except RuntimeError:
        raise EvidenceError("Cannot resolve evidence store parent.") from None
    require(parent == Path(os.path.normpath(path.parent)), "Unsafe store parent.")
    require(parent / path.name != ROOT
            and not any(p.samefile(ROOT) for p in (parent, *parent.parents)),
            "The evidence store must be outside the project.")
    return parent / path.name


def _directory(stack: ExitStack, name: str | Path, parent: int | None = None) -> int:
    fd = os.open(name, _DIR_FLAGS, dir_fd=parent)
    stack.callback(os.close, fd)
    info = os.fstat(fd)
    require(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700,
            "Expected an owner-only evidence directory with mode 0700.")
    return fd


def _valid_links(root: int, info: os.stat_result) -> bool:
    if info.st_nlink == 1:
        return True
    if info.st_nlink != 2:
        return False
    # A crash after link(2) can leave the original staging name in root.
    # The published inode must account for both links without following any.
    for name in os.listdir(root):
        if re.fullmatch(r"\.pending-[0-9a-f]{32}", name):
            staged = os.stat(name, dir_fd=root, follow_symlinks=False)
            if os.path.samestat(staged, info):
                return (stat.S_ISREG(staged.st_mode) and staged.st_nlink == 2
                        and staged.st_uid == os.geteuid()
                        and stat.S_IMODE(staged.st_mode) == 0o400)
    return False


def _read(root: int, directory: int, name: str, limit: int) -> bytes:
    before = os.stat(name, dir_fd=directory, follow_symlinks=False)
    require(stat.S_ISREG(before.st_mode), "Invalid evidence file type.")
    fd = os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=directory)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        require(
            os.path.samestat(before, info) and stat.S_ISREG(info.st_mode)
            and info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o400
            and info.st_size <= limit and _valid_links(root, info),
            "Unsafe or oversized evidence file.",
        )
        data = stream.read(info.st_size + 1)
        require(len(data) == info.st_size, "Evidence size changed.")
        return data


def _publish(root: int, directory: int, name: str, data: bytes) -> None:
    # Stage outside records/ so incomplete writes never appear as records.
    temporary = ".pending-" + secrets.token_hex(16)
    fd = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW,
                 0o600, dir_fd=root)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fchmod(fd, 0o400)
            os.fsync(fd)
        # link(2) is atomic and never replaces an existing directory entry.
        os.link(temporary, name, src_dir_fd=root, dst_dir_fd=directory,
                follow_symlinks=False)
        os.fsync(directory)
    finally:
        # The staging name is disposable even after the object was linked.
        os.unlink(temporary, dir_fd=root)
        os.fsync(root)
    require(_read(root, directory, name, len(data)) == data, "Evidence readback failed.")


def _record_names(directory: int) -> list[str]:
    names = sorted(os.listdir(directory))
    require(all(name == f"{i:012d}.json" for i, name in enumerate(names, 1)),
            "Missing or unexpected evidence record.")
    return names


class EvidenceStore:
    """Use locked(write=True) around the whole read/check/publish transaction."""

    def __init__(self, root: Path):
        self._active = threading.local()
        with _storage_errors(), ExitStack() as stack:
            self.root = _location(root)
            descriptors = self._open(stack)
            self._identity = tuple(os.fstat(fd) for fd in descriptors)

    @classmethod
    def create(cls, root: Path) -> EvidenceStore:
        with _storage_errors(), ExitStack() as stack:
            path = _location(root)
            path.mkdir(mode=0o700)
            fd = _directory(stack, path)
            for child in ("objects", "records"):
                os.mkdir(child, mode=0o700, dir_fd=fd)
            os.fsync(fd)
            parent = os.open(path.parent, _DIR_FLAGS)
            stack.callback(os.close, parent)
            os.fsync(parent)
            return cls(path)

    def _open(self, stack: ExitStack) -> tuple[int, int, int]:
        root = _directory(stack, self.root)
        return root, _directory(stack, "objects", root), _directory(stack, "records", root)

    @contextmanager
    def locked(self, *, write: bool) -> Iterator[EvidenceStore]:
        require(type(write) is bool, "Invalid evidence lock mode.")
        with _storage_errors():
            if hasattr(self._active, "fds"):
                require(not write or self._active.write, "Cannot upgrade a shared lock.")
                yield self
                return
            with ExitStack() as stack:
                fds = self._open(stack)
                fcntl.flock(fds[0], fcntl.LOCK_EX if write else fcntl.LOCK_SH)
                require(all(os.path.samestat(old, os.fstat(fd))
                            for old, fd in zip(self._identity, fds)),
                        "Evidence store directories changed.")
                self._active.fds = fds
                self._active.write = write
                try:
                    yield self
                finally:
                    del self._active.fds, self._active.write
                    fcntl.flock(fds[0], fcntl.LOCK_UN)

    def put(self, data: bytes) -> str:
        require(type(data) is bytes, "Expected object bytes.")
        name = sha256(data)
        with self.locked(write=True):
            root, objects, _ = self._active.fds
            try:
                existing = _read(root, objects, name, len(data))
            except FileNotFoundError:
                _publish(root, objects, name, data)
            else:
                require(existing == data, "Conflicting evidence object.")
        return name

    def get(self, digest: str, limit: int) -> bytes:
        require(type(digest) is str and bool(re.fullmatch("[0-9a-f]{64}", digest))
                and type(limit) is int and limit >= 0, "Invalid object request.")
        with self.locked(write=False):
            root, objects, _ = self._active.fds
            data = _read(root, objects, digest, limit)
            require(sha256(data) == digest, "Evidence object digest mismatch.")
            return data

    def append(self, sequence: int, data: bytes) -> None:
        require(type(sequence) is int and 1 <= sequence < 10**12
                and type(data) is bytes and 0 < len(data) <= MAX_RECORD,
                "Invalid evidence record.")
        with self.locked(write=True):
            root, _, records = self._active.fds
            require(sequence == len(_record_names(records)) + 1,
                    "Expected the next evidence record number.")
            _publish(root, records, f"{sequence:012d}.json", data)

    def entries(self) -> Iterator[bytes]:
        with self.locked(write=False):
            fds = self._active.fds
            records = fds[2]
            for name in _record_names(records):
                require(getattr(self._active, "fds", None) is fds, "Record lock expired.")
                data = _read(fds[0], records, name, MAX_RECORD)
                require(bool(data), "Empty evidence record.")
                yield data
