"""Shared offline checks. Never execute or extract a candidate."""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import stat
import subprocess
import zipfile
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from validate_activation_authority import NGINX_DIGEST
from validate_candidate_receipt import validate_receipt

ROOT = Path(__file__).resolve().parents[2]
MIB = 1024 * 1024
REGISTRY = "ghcr.io/nthu-physics-sa-it/pastexam"
AUTHORITY = "production-image-authority.env"
RECEIPT = "candidate-receipt.json"
MANIFEST = "release-manifest.env"
LIST = ".release-files.sha256"
SOURCE = ".release-source-sha"
RECEIPT_SUM = "candidate-receipt.sha256"
CANDIDATE = {SOURCE, LIST, RECEIPT, RECEIPT_SUM, MANIFEST, AUTHORITY}


class EvidenceError(ValueError):
    """Safe diagnostic containing no input data."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise EvidenceError(message)


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass(frozen=True)
class Identity:
    sha: str
    run: int
    attempt: int

    def __post_init__(self) -> None:
        require(bool(re.fullmatch("[0-9a-f]{40}", self.sha)), "Invalid commit.")
        for number in (self.run, self.attempt):
            require(type(number) is int and number > 0, "Invalid CI run or attempt.")


def _safe_path(name: str) -> bool:
    return (
        name.isprintable() and "\\" not in name and ":" not in name
        and not {"", ".", "..", ".git"}.intersection(name.casefold().split("/"))
    )


def checksums(values: dict[str, str]) -> bytes:
    return "".join(f"{value}  {name}\n" for name, value in values.items()).encode()


def read_bundle(path: Path, pin: str, *, snapshot: bool = False) -> dict[str, bytes]:
    require(path.is_file(), "Expected a regular ZIP file.")
    with path.open("rb") as stream:
        raw = stream.read(4 * MIB + 1)
    require(len(raw) <= 4 * MIB and digest(raw) == pin, "ZIP digest or size mismatch.")
    files = {}
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        infos = archive.infolist()
        require(0 < len(infos) <= 100, "Unexpected ZIP member count.")
        require(sum(i.file_size for i in infos) <= 8 * MIB, "ZIP content too large.")
        for item in infos:
            name = item.orig_filename
            require(
                name == item.filename and _safe_path(name) and name not in files
                and item.file_size <= 2 * MIB and not item.flag_bits & 1
                and stat.S_IFMT(item.external_attr >> 16) in (0, stat.S_IFREG)
                and item.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED),
                "Unsafe, duplicate or unsupported ZIP member.",
            )
            files[name] = archive.read(item)
    excluded = {"SHA256SUMS", "source.json"} if snapshot else {"SHA256SUMS"}
    expected = checksums({n: digest(files[n]) for n in sorted(files.keys() - excluded)})
    require(files.get("SHA256SUMS") == expected, "ZIP inventory mismatch.")
    return files


def document(raw: bytes) -> dict:
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "Duplicate JSON key.")
            result[key] = value
        return result

    def reject_number(_):
        raise EvidenceError("Non-integer JSON number.")

    result = json.loads(raw.decode("utf-8"), object_pairs_hook=unique,
                        parse_float=reject_number, parse_constant=reject_number)
    require(type(result) is dict, "Expected a JSON object.")
    return result


def match(actual: dict, expected: dict, label: str, *, exact: bool = False) -> None:
    # JSON comparisons must distinguish true from 1, even inside nested objects.
    if exact:
        require(set(actual) == set(expected), f"Unexpected {label} fields.")
    for key, value in expected.items():
        require(key in actual and json.dumps(actual[key], sort_keys=True)
                == json.dumps(value, sort_keys=True), f"Inconsistent {label}.")


def _git(*args: str, data: bytes = b"", git_root: Path | None = None) -> bytes:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_NO_LAZY_FETCH="1", GIT_ALLOW_PROTOCOL="", GIT_TERMINAL_PROMPT="0",
               GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
    return subprocess.run(
        ["git", "--no-replace-objects", "--no-optional-locks", *args],
        input=data, cwd=git_root or ROOT, env=env, check=True, timeout=30,
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
    ).stdout


@dataclass(frozen=True)
class SourceTree:
    tree_sha: str
    objects: dict[str, str]
    hashes: dict[str, str]
    modes: dict[str, int]


def source_tree(sha: str, *, git_root: Path | None = None) -> SourceTree:
    """Read trusted local Git objects only. Ignore the checkout and replace refs."""
    require(_git("cat-file", "-t", sha, git_root=git_root) == b"commit\n", "Expected a commit.")
    tree = _git("rev-parse", "--verify", sha + "^{tree}", git_root=git_root).decode().strip()
    rows = _git("ls-tree", "-rlz", sha, git_root=git_root).rstrip(b"\0").split(b"\0")
    objects = {}
    modes = {}
    total = 0
    for row in rows:
        header, path = row.split(b"\t", 1)
        mode, kind, oid, size = header.split()
        name = path.decode()
        require(kind == b"blob" and mode in (b"100644", b"100755")
                and _safe_path(name) and name not in objects, "Unsupported Git entry.")
        total += int(size)
        objects[name] = oid.decode()
        modes[name] = int(mode, 8) & 0o777
    require(total <= 64 * MIB and len(objects) <= 10000, "Source exceeds v1 limits.")
    batch = "".join(oid + "\n" for oid in objects.values()).encode()
    blobs = io.BytesIO(_git("cat-file", "--batch", data=batch, git_root=git_root))
    files = {}
    for name, oid in objects.items():
        actual, kind, size = blobs.readline().split()
        require(actual.decode() == oid and kind == b"blob", "Unexpected Git object.")
        files[name] = digest(blobs.read(int(size)))
        require(blobs.read(1) == b"\n", "Truncated Git object.")
    return SourceTree(tree, objects, files, modes)


def candidate_manifest(
    files: dict[str, bytes], identity: Identity, tracked: dict[str, str]
) -> tuple[dict, bytes]:
    """Check first-preparation inputs and reproduce the exact receipt-bound host manifest."""
    sha, run, attempt = identity.sha, identity.run, identity.attempt
    require(files[SOURCE] == f"{sha}\n".encode(), "Source marker mismatch.")
    require(files[LIST] == checksums(tracked), "Git file inventory mismatch.")
    receipt = document(files[RECEIPT])
    canonical = json.dumps(receipt, sort_keys=True, separators=(",", ":")) + "\n"
    require(files[RECEIPT] == canonical.encode(), "Noncanonical candidate receipt.")
    require(files[RECEIPT_SUM] == checksums({RECEIPT: digest(files[RECEIPT])}),
            "Candidate receipt checksum mismatch.")
    match(receipt, {
        "schema_version": 1, "workflow_run_id": run, "workflow_run_attempt": attempt,
        "source_ci_run_id": run, "source_ci_run_attempt": attempt,
    }, "candidate identity")
    package = receipt["package_sha256"]
    require(bool(re.fullmatch("[0-9a-f]{64}", package)), "Invalid package digest.")
    authority = re.fullmatch(
        rb"source_sha=([0-9a-f]{40})\nfrontend_digest=(sha256:[0-9a-f]{64})\n"
        rb"backend_digest=(sha256:[0-9a-f]{64})\n", files[AUTHORITY],
    )
    require(authority is not None and authority[1].decode() == sha, "Invalid image authority.")
    frontend, backend = authority[2].decode(), authority[3].decode()
    file_hash = digest(files[LIST])
    validate_receipt(receipt, {
        "release_sha": sha, "frontend_digest": frontend, "backend_digest": backend,
        "nginx_digest": NGINX_DIGEST, "source_archive_sha256": package,
        "release_files_sha256": file_hash,
    })
    datetime.strptime(receipt["prepared_at"], "%Y-%m-%dT%H:%M:%SZ")
    expected = {
        "release_sha": sha, "workflow_run_id": run, "workflow_run_attempt": attempt,
        "source_ci_run_id": run, "source_ci_run_attempt": attempt,
        "frontend_image": f"{REGISTRY}:frontend-{sha}@{frontend}",
        "frontend_image_digest": frontend,
        "backend_image": f"{REGISTRY}:backend-{sha}@{backend}",
        "backend_image_digest": backend,
        "nginx_image": f"nginx:1.29.2@{NGINX_DIGEST}", "nginx_image_digest": NGINX_DIGEST,
        "created_at": receipt["prepared_at"], "source_archive_sha256": package,
        "release_files_sha256": file_hash,
    }
    manifest = "".join(f"{key}={value}\n" for key, value in expected.items()).encode()
    match(receipt, {"release_manifest_sha256": digest(manifest)}, "manifest checksum")
    return receipt, manifest


def verify_candidate(files: dict[str, bytes], identity: Identity, tracked: dict[str, str]) -> dict:
    """Both supported formats require the archived bytes to match the bound manifest."""
    receipt, manifest = candidate_manifest(files, identity, tracked)
    require(files[MANIFEST] == manifest, "Release manifest mismatch.")
    return receipt
