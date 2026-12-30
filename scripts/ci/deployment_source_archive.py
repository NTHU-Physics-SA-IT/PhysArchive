"""Check an original candidate archive entirely in memory, without extraction."""

from __future__ import annotations

import hashlib
import io
import stat
import sys
import tarfile
import zlib
from pathlib import Path, PurePosixPath

if __name__ == "__main__" and sys.flags.isolated:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from deployment_evidence import LIST, SOURCE, SourceTree, checksums, source_tree

MAX_COMPRESSED = 32 * 1024 * 1024
MAX_EXPANDED = 64 * 1024 * 1024
MAX_MEMBERS = 10_000


def verify_source_archive(
    path: Path,
    expected_sha256: str,
    tree: SourceTree,
    release_sha: str,
    file_list: bytes,
) -> dict[str, bytes]:
    """Verify the entire archive, then return the two original marker byte strings."""
    try:
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_COMPRESSED:
            raise ValueError
        with path.open("rb") as stream:
            compressed = stream.read(MAX_COMPRESSED + 1)
        digest = hashlib.sha256(compressed).hexdigest()
        if len(compressed) != info.st_size or digest != expected_sha256:
            raise ValueError
        decoder = zlib.decompressobj(wbits=31)
        raw = decoder.decompress(compressed, MAX_EXPANDED + 1)
        if len(raw) > MAX_EXPANDED or not decoder.eof or decoder.unused_data:
            raise ValueError

        # Bound hidden PAX headers too, before tarfile interprets their records.
        offset = count = 0
        regular = (tarfile.REGTYPE, tarfile.AREGTYPE)
        while any(raw[offset : offset + 512]):
            header = raw[offset : offset + 512]
            entry = tarfile.TarInfo.frombuf(header, "utf-8", "strict")
            offset += 512
            count += 1
            if count > MAX_MEMBERS or not 0 <= entry.size <= len(raw) - offset:
                raise ValueError
            if entry.type in (tarfile.XGLTYPE, tarfile.XHDTYPE):
                end = offset + entry.size
                if entry.size > 16384 or b"GNU.sparse" in raw[offset:end]:
                    raise ValueError
            elif entry.type not in (*regular, tarfile.DIRTYPE):
                raise ValueError
            offset += (entry.size + 511) // 512 * 512
        if len(raw) % 512 or len(raw) - offset < 1024 or any(memoryview(raw)[offset:]):
            raise ValueError

        source = (release_sha + "\n").encode()
        metadata = {
            SOURCE: hashlib.sha256(source).hexdigest(),
            LIST: hashlib.sha256(file_list).hexdigest(),
        }
        markers = {}
        files = tree.hashes
        if not files or files.keys() & metadata.keys():
            raise ValueError
        pending = files | metadata
        directories = {str(p) for name in files for p in PurePosixPath(name).parents}
        if directories.intersection(pending):
            raise ValueError
        seen: set[str] = set()
        stream_data = io.BytesIO(raw)
        with tarfile.open(fileobj=stream_data, mode="r:", errors="strict") as archive:
            for member in archive:
                name = member.name
                if (
                    name in seen
                    or not name.isprintable()
                    or "\\" in name
                    or ":" in name
                    or {"", ".", "..", ".git"}.intersection(name.casefold().split("/"))
                    or member.mode & 0o7022
                    or member.linkname
                    or member.pax_headers.get("comment", release_sha) != release_sha
                    or "size" in member.pax_headers
                ):
                    raise ValueError
                seen.add(name)
                if member.isdir() and name in directories and not member.size and member.mode == 0o755:
                    continue
                if member.type not in regular or name not in pending:
                    raise ValueError
                if member.mode != (0o600 if name in metadata else tree.modes[name]):
                    raise ValueError
                start = member.offset_data
                data = memoryview(raw)[start : start + member.size]
                if hashlib.sha256(data).hexdigest() != pending.pop(name):
                    raise ValueError
                if name in metadata:
                    markers[name] = bytes(data)
            if pending or archive.offset != offset:
                raise ValueError
        return markers
    except (
        OSError, ValueError, ArithmeticError, RecursionError, tarfile.TarError, zlib.error
    ):
        raise ValueError("Original source archive verification failed.") from None


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("digest")
    parser.add_argument("commit")
    args = parser.parse_args()
    if len(args.commit) != 40 or any(c not in "0123456789abcdef" for c in args.commit):
        parser.error("Expected a full lowercase commit ID.")
    source = source_tree(args.commit)
    verify_source_archive(args.archive, args.digest, source, args.commit, checksums(source.hashes))
