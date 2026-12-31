#!/usr/bin/env python3
"""Root-owned, fail-closed production deployment state and control plane."""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from contextlib import AbstractContextManager
from dataclasses import asdict, dataclass
from dataclasses import replace as dataclass_replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Self

SHA_PATTERN = re.compile(r"^[0-9a-f]{40}$")
DIGEST_PATTERN = re.compile(r"^[0-9a-f]{64}$")
REQUEST_ID_PATTERN = re.compile(r"^[a-z][a-z0-9-]{7,79}$")
REVISION_PATTERN = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")
ALEMBIC_REVISION_PATTERN = re.compile(r"^[0-9a-f]{12}$")
IMAGE_PATTERN = re.compile(r"^[A-Za-z0-9./_-]+:[A-Za-z0-9_.-]+@sha256:[0-9a-f]{64}$")
ACTIVATION_FAILURE_STAGES = frozenset(
    {
        "startup",
        "helper-authority",
        "external-config",
        "candidate-contract",
        "mutation-lock",
        "compose-structure",
        "image-contract",
        "production-values",
        "runtime-compose-config",
        "ingress-contract",
        "persistent-services",
        "postgres-readiness",
        "redis-readiness",
        "minio-preflight",
        "class-zero-before",
        "postgres-backup",
        "minio-manifest",
        "class-zero-after",
        "application-cutover",
        "internal-health",
        "external-health",
        "bounded-observation",
        "activation-marker",
        "engine-evidence",
    }
)
OBSERVATION_KEYS = frozenset(
    {
        "schema_version",
        "current_active_sha",
        "db_current_revision",
        "expected_revision",
        "migration_delta",
        "schema_match",
        "failed_stage",
    }
)
PRODUCTION_DATABASE_CONTAINER = "pastexam-postgres"
LIVE_REVISION_MARKER = "__PASTEXAM_LIVE_REVISION__"
LIVE_REVISION_MAX_OUTPUT_BYTES = 16 * 1024
LIVE_REVISION_SQL = f"""\
BEGIN TRANSACTION READ ONLY;
SELECT '{LIVE_REVISION_MARKER}' || json_build_object(
    'read_only', current_setting('transaction_read_only') = 'on',
    'ledger_row_count', count(*)::integer,
    'current_revision', CASE WHEN count(*) = 1 THEN min(version_num) END
)::text
FROM alembic_version;
ROLLBACK;
"""
NGINX_DIGEST = "sha256:029d4461bd98f124e531380505ceea2072418fdf28752aa73b7b273ba3048903"
# The host controller is installed standalone. These captured identities only
# restrict the exception; they never replace fresh GitHub and operator review.
# target -> (source CI run on attempt 1, activation run, activation attempt)
HISTORICAL_TARGETS = {
    "a67eccf55dd3b9fec5392972334d94312fd835f3": (35482683696, 37095395635, 1),
    "30b37e2ca2efd11e662c122b9c0cc888f5590596": (35446646324, 35450514899, 2),
}
HISTORICAL_REQUEST = re.compile(r"history-[0-9a-f]{64}")
CANDIDATE_RECEIPT_KEYS = frozenset(
    {
        "schema_version",
        "kind",
        "source_sha",
        "workflow_run_id",
        "workflow_run_attempt",
        "source_ci_run_id",
        "source_ci_run_attempt",
        "prepared_at",
        "image_digests",
        "package_sha256",
        "release_files_sha256",
        "release_manifest_sha256",
        "release_id",
        "release_path",
        "outcome",
    }
)
TERMINAL_STATES = frozenset({"ACTIVE", "FAILED", "ROLLED_BACK"})
LEGAL_TRANSITIONS = {
    "PREPARED": frozenset({"ACTIVATING", "ROLLING_BACK", "FAILED"}),
    "ACTIVATING": frozenset({"ACTIVE", "FAILED"}),
    "ROLLING_BACK": frozenset({"ROLLED_BACK", "FAILED"}),
    "ACTIVE": frozenset(),
    "FAILED": frozenset(),
    "ROLLED_BACK": frozenset(),
}
ACTIVE_KEYS = frozenset(
    {
        "schema_version",
        "active_sha",
        "active_release_directory",
        "manifest_sha256",
        "activation_request_id",
        "activation_workflow",
        "activated_at",
        "database_revision",
        "previous_active_sha",
        "receipt_reference",
        "receipt_sha256",
    }
)
REQUEST_CONTRACT_KEYS = frozenset(
    {
        "schema_version",
        "request_id",
        "operation",
        "target_sha",
        "source_ci_run_id",
        "source_ci_run_attempt",
        "workflow_run_id",
        "workflow_run_attempt",
    }
)
REQUEST_STATE_KEYS = REQUEST_CONTRACT_KEYS | {
    "state",
    "phase",
    "previous_active_sha",
    "created_at",
    "updated_at",
    "worker_dispatched",
    "worker_unit",
    "failure",
    "receipt_reference",
    "receipt_sha256",
}


class DeploymentError(RuntimeError):
    """Deployment authority, state, or transition is invalid."""


class PreflightFailure(DeploymentError):
    """A protected preflight failed with optional sanitized observation evidence."""

    def __init__(self, evidence: dict[str, Any] | None = None):
        super().__init__("Production activation preflight failed closed.")
        self.evidence = evidence


def utc_now() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    try:
        with path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
    except OSError as error:
        raise DeploymentError(f"Cannot checksum {path.name}.") from error
    return digest.hexdigest()


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise DeploymentError(f"Duplicate JSON key: {key}")
        result[key] = value
    return result


def _load_json(path: Path, *, label: str) -> dict[str, Any]:
    try:
        payload = json.loads(
            path.read_text(encoding="utf-8"), object_pairs_hook=_reject_duplicate_keys
        )
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise DeploymentError(f"Cannot read valid {label} JSON.") from error
    if not isinstance(payload, dict):
        raise DeploymentError(f"The {label} must be a JSON object.")
    return payload


def _fsync_directory(path: Path) -> None:
    if os.name == "nt":
        return
    descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def atomic_write_bytes(path: Path, content: bytes, *, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.partial-", dir=path.parent
    )
    temporary = Path(temporary_name)
    replaced = False
    try:
        with os.fdopen(descriptor, "wb", closefd=True) as stream:
            if hasattr(os, "fchmod"):
                os.fchmod(stream.fileno(), mode)
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        if not hasattr(os, "fchmod"):
            os.chmod(temporary, mode)
        os.replace(temporary, path)
        replaced = True
        _fsync_directory(path.parent)
    finally:
        if not replaced:
            temporary.unlink(missing_ok=True)


def _canonical_json(payload: dict[str, Any]) -> bytes:
    return (
        json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        + "\n"
    ).encode("utf-8")


def atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    atomic_write_bytes(path, _canonical_json(payload))


def read_env_file(path: Path) -> dict[str, str]:
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as error:
        raise DeploymentError(
            "Cannot read the current-release environment view."
        ) from error
    values: dict[str, str] = {}
    for line in lines:
        if not line or line.startswith("#"):
            continue
        key, separator, value = line.partition("=")
        if not separator or not key or key in values or any(c in key for c in "\r\n"):
            raise DeploymentError("Current-release environment view is malformed.")
        values[key] = value
    return values


def read_checksum_file(path: Path, *, expected_name: str) -> str:
    try:
        line = path.read_text(encoding="utf-8").strip()
    except OSError as error:
        raise DeploymentError(f"Cannot read {path.name}.") from error
    match = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9._-]+)", line)
    if match is None or match.group(2) != expected_name:
        raise DeploymentError(f"{path.name} is malformed.")
    return match.group(1)


def verify_release_files(release: Path, checksum_path: Path) -> None:
    try:
        lines = checksum_path.read_text(encoding="utf-8").splitlines()
    except OSError as error:
        raise DeploymentError(
            "Cannot read release-files checksum authority."
        ) from error
    if not lines:
        raise DeploymentError("Release-files checksum authority is empty.")
    observed: set[str] = set()
    for line in lines:
        match = re.fullmatch(r"([0-9a-f]{64})  ([^\r\n]+)", line)
        if match is None:
            raise DeploymentError("Release-files checksum authority is malformed.")
        relative = Path(match.group(2))
        if relative.is_absolute() or ".." in relative.parts:
            raise DeploymentError("Release-files checksum path is unsafe.")
        normalized = relative.as_posix()
        if normalized in observed:
            raise DeploymentError("Release-files checksum path is duplicated.")
        observed.add(normalized)
        target = release / relative
        if not target.is_file() or sha256_file(target) != match.group(1):
            raise DeploymentError("Candidate release file checksum disagrees.")


def _legacy_nginx_authority_is_exact(compose_path: Path) -> bool:
    try:
        lines = compose_path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return False
    in_nginx = False
    images: list[str] = []
    for line in lines:
        if re.fullmatch(r"  nginx:\s*", line):
            in_nginx = True
            continue
        if in_nginx and re.fullmatch(r"  [A-Za-z0-9_-]+:\s*", line):
            break
        match = re.fullmatch(r"    image:\s*([^\s#]+)\s*", line)
        if in_nginx and match:
            images.append(match.group(1))
    return images == ["nginx:1.29.2"]


def verify_candidate(
    config: DeploymentConfig,
    target_sha: str,
    request: RequestContract,
    *,
    allow_activated: bool = False,
) -> dict[str, Any]:
    _require_sha(target_sha, label="Target SHA")
    request.validate()
    if request.target_sha != target_sha:
        raise DeploymentError("Candidate target disagrees with the request.")
    release = config.releases_root / target_sha
    if (
        not release.is_dir()
        or release.resolve().parent != config.releases_root.resolve()
    ):
        raise DeploymentError("Exact-SHA candidate directory is unavailable.")
    source_path = release / ".release-source-sha"
    try:
        if source_path.read_text(encoding="utf-8").strip() != target_sha:
            raise DeploymentError("Candidate source SHA disagrees.")
    except OSError as error:
        raise DeploymentError("Candidate source authority is unavailable.") from error

    files_authority = release / ".release-files.sha256"
    verify_release_files(release, files_authority)
    manifest_path = release / "release-manifest.env"
    receipt_path = release / "candidate-receipt.json"
    manifest = read_env_file(manifest_path)
    receipt = _load_json(receipt_path, label="candidate receipt")
    if set(receipt) != CANDIDATE_RECEIPT_KEYS:
        raise DeploymentError("Candidate receipt has an unexpected schema.")
    manifest_checksum = sha256_file(manifest_path)
    receipt_checksum = sha256_file(receipt_path)
    if (
        read_checksum_file(
            release / "candidate-receipt.sha256", expected_name="candidate-receipt.json"
        )
        != receipt_checksum
    ):
        raise DeploymentError("Candidate receipt checksum disagrees.")
    files_checksum = sha256_file(files_authority)
    image_digests = receipt.get("image_digests")
    legacy_rollback = (
        request.operation == "rollback"
        and isinstance(image_digests, dict)
        and set(image_digests) == {"frontend", "backend"}
        and "nginx_image" not in manifest
        and "nginx_image_digest" not in manifest
        and _legacy_nginx_authority_is_exact(release / "docker/docker-compose.prod.yml")
    )
    required_manifest = {
        "release_sha": target_sha,
        "source_ci_run_id": str(request.source_ci_run_id),
        "source_ci_run_attempt": str(request.source_ci_run_attempt),
    }
    if not legacy_rollback:
        required_manifest["nginx_image_digest"] = NGINX_DIGEST
    for key, value in required_manifest.items():
        if manifest.get(key) != value:
            raise DeploymentError(f"Candidate manifest field {key} disagrees.")
    if not isinstance(image_digests, dict) or (
        set(image_digests) != {"frontend", "backend", "nginx"} and not legacy_rollback
    ):
        raise DeploymentError("Candidate image authority is malformed.")
    image_digests = dict(image_digests)
    if legacy_rollback:
        image_digests["nginx"] = NGINX_DIGEST
    for component, digest in image_digests.items():
        if (
            not isinstance(digest, str)
            or re.fullmatch(r"sha256:[0-9a-f]{64}", digest) is None
        ):
            raise DeploymentError(f"Candidate {component} digest is malformed.")
    expected_receipt = {
        "schema_version": 1,
        "kind": "production-candidate-preparation",
        "source_sha": target_sha,
        "source_ci_run_id": request.source_ci_run_id,
        "source_ci_run_attempt": request.source_ci_run_attempt,
        "release_manifest_sha256": manifest_checksum,
        "release_files_sha256": files_checksum,
        "release_id": target_sha,
        "release_path": f"releases/{target_sha}",
        "outcome": "verified",
    }
    for key, value in expected_receipt.items():
        if receipt.get(key) != value:
            raise DeploymentError(f"Candidate receipt field {key} disagrees.")
    if image_digests["nginx"] != NGINX_DIGEST:
        raise DeploymentError("Candidate nginx digest disagrees.")
    for component in ("frontend", "backend", "nginx"):
        if component == "nginx" and legacy_rollback:
            manifest_digest = NGINX_DIGEST
            image = f"nginx:1.29.2@{NGINX_DIGEST}"
        else:
            manifest_digest = manifest.get(f"{component}_image_digest")
            image = manifest.get(f"{component}_image")
        if manifest_digest != image_digests[component] or not isinstance(image, str):
            raise DeploymentError(
                f"Candidate {component} manifest authority disagrees."
            )
        if IMAGE_PATTERN.fullmatch(image) is None or not image.endswith(
            f"@{image_digests[component]}"
        ):
            raise DeploymentError(f"Candidate {component} image is not digest-pinned.")
    activated = release / ".activated"
    if request.operation == "activate" and activated.exists() and not allow_activated:
        raise DeploymentError("A normal activation target is already marked activated.")
    if activated.exists():
        try:
            marker = activated.read_text(encoding="utf-8").strip()
        except OSError as error:
            raise DeploymentError(
                "Candidate activation marker is unreadable."
            ) from error
        if marker != manifest_checksum:
            raise DeploymentError("Candidate activation marker disagrees.")
    return {
        "release_directory": str(release),
        "manifest_sha256": manifest_checksum,
        "candidate_receipt": str(receipt_path),
        "candidate_receipt_sha256": receipt_checksum,
        "image_digests": image_digests,
        "prepared_at": receipt.get("prepared_at"),
    }


def _literal_assignment(module: ast.Module, name: str) -> Any:
    values: list[Any] = []
    for node in module.body:
        value_node: ast.expr | None = None
        if isinstance(node, ast.Assign) and any(
            isinstance(target, ast.Name) and target.id == name
            for target in node.targets
        ):
            value_node = node.value
        elif (
            isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
            and node.target.id == name
        ):
            value_node = node.value
        if value_node is not None:
            try:
                values.append(ast.literal_eval(value_node))
            except (ValueError, TypeError) as error:
                raise DeploymentError(
                    "Candidate migration authority is not literal."
                ) from error
    if len(values) != 1:
        raise DeploymentError("Candidate migration authority is ambiguous.")
    return values[0]


def _candidate_migration_graph(release: Path) -> tuple[str, dict[str, tuple[str, ...]]]:
    checksum_path = release / ".release-files.sha256"
    try:
        checksum_lines = checksum_path.read_text(encoding="utf-8").splitlines()
    except OSError as error:
        raise DeploymentError(
            "Candidate migration authority is unavailable."
        ) from error
    prefix = "backend/alembic/versions/"
    migration_paths: list[Path] = []
    for line in checksum_lines:
        match = re.fullmatch(r"[0-9a-f]{64}  ([^\r\n]+)", line)
        if match is None:
            raise DeploymentError("Candidate migration authority is malformed.")
        relative = match.group(1)
        if relative.startswith(prefix) and relative.endswith(".py"):
            migration_paths.append(release / relative)
    if not migration_paths:
        raise DeploymentError("Candidate migration graph is unavailable.")

    parents_by_revision: dict[str, tuple[str, ...]] = {}
    for path in migration_paths:
        if (
            path.is_symlink()
            or not path.is_file()
            or not path.resolve().is_relative_to(release.resolve())
        ):
            raise DeploymentError("Candidate migration path is unsafe.")
        try:
            module = ast.parse(path.read_text(encoding="utf-8"), filename=path.name)
        except (OSError, UnicodeDecodeError, SyntaxError) as error:
            raise DeploymentError("Candidate migration graph is unreadable.") from error
        revision = _literal_assignment(module, "revision")
        down_revision = _literal_assignment(module, "down_revision")
        if (
            not isinstance(revision, str)
            or ALEMBIC_REVISION_PATTERN.fullmatch(revision) is None
            or revision in parents_by_revision
        ):
            raise DeploymentError("Candidate migration revision is malformed.")
        if down_revision is None:
            parents: tuple[str, ...] = ()
        elif isinstance(down_revision, str):
            parents = (down_revision,)
        elif isinstance(down_revision, (tuple, list)):
            parents = tuple(down_revision)
        else:
            raise DeploymentError("Candidate migration lineage is malformed.")
        if any(
            not isinstance(parent, str)
            or ALEMBIC_REVISION_PATTERN.fullmatch(parent) is None
            for parent in parents
        ) or len(set(parents)) != len(parents):
            raise DeploymentError("Candidate migration lineage is malformed.")
        parents_by_revision[revision] = parents

    referenced = {
        parent for parents in parents_by_revision.values() for parent in parents
    }
    if not referenced.issubset(parents_by_revision):
        raise DeploymentError("Candidate migration lineage is incomplete.")
    heads = set(parents_by_revision) - referenced
    if len(heads) != 1:
        raise DeploymentError("Candidate migration graph does not have one head.")
    head = next(iter(heads))
    visiting: set[str] = set()
    visited: set[str] = set()

    def validate_lineage(revision: str) -> None:
        if revision in visiting:
            raise DeploymentError("Candidate migration graph contains a cycle.")
        if revision in visited:
            return
        visiting.add(revision)
        for parent in parents_by_revision[revision]:
            validate_lineage(parent)
        visiting.remove(revision)
        visited.add(revision)

    validate_lineage(head)
    if visited != set(parents_by_revision):
        raise DeploymentError("Candidate migration graph is disconnected.")
    return head, parents_by_revision


def _migration_delta(
    current: str, expected: str, parents_by_revision: dict[str, tuple[str, ...]]
) -> int | None:
    if current == expected:
        return 0
    if current not in parents_by_revision or expected not in parents_by_revision:
        return None
    distances: list[int] = []

    def visit(revision: str, distance: int, path: frozenset[str]) -> None:
        if len(distances) > 1 or revision in path:
            return
        if revision == current:
            distances.append(distance)
            return
        for parent in parents_by_revision[revision]:
            visit(parent, distance + 1, path | {revision})

    visit(expected, 0, frozenset())
    return distances[0] if len(distances) == 1 else None


def _live_database_revision(*, docker: str) -> str | None:
    format_value = (
        '{{.Name}}|{{index .Config.Labels "com.docker.compose.project"}}'
        '|{{index .Config.Labels "com.docker.compose.service"}}'
        "|{{.State.Status}}|{{if .State.Health}}{{.State.Health.Status}}{{end}}"
    )
    try:
        identity = subprocess.run(
            [
                docker,
                "inspect",
                "--format",
                format_value,
                PRODUCTION_DATABASE_CONTAINER,
            ],
            text=True,
            capture_output=True,
            check=False,
            timeout=10,
        )
        if (
            identity.returncode != 0
            or identity.stdout.strip()
            != f"/{PRODUCTION_DATABASE_CONTAINER}|pastexam|db|running|healthy"
        ):
            return None
        process = subprocess.run(
            [
                docker,
                "exec",
                "-i",
                PRODUCTION_DATABASE_CONTAINER,
                "sh",
                "-lc",
                (
                    "exec psql -X --no-psqlrc -q -A -t -v ON_ERROR_STOP=1 "
                    '-U "$POSTGRES_USER" -d "$POSTGRES_DB"'
                ),
            ],
            input=LIVE_REVISION_SQL,
            text=True,
            capture_output=True,
            check=False,
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    output = process.stdout or ""
    if (
        process.returncode != 0
        or len(output.encode("utf-8")) > LIVE_REVISION_MAX_OUTPUT_BYTES
    ):
        return None
    marked = [
        line[len(LIVE_REVISION_MARKER) :]
        for line in output.splitlines()
        if line.startswith(LIVE_REVISION_MARKER)
    ]
    if len(marked) != 1:
        return None
    try:
        payload = json.loads(marked[0], object_pairs_hook=_reject_duplicate_keys)
    except (json.JSONDecodeError, DeploymentError):
        return None
    if (
        not isinstance(payload, dict)
        or set(payload) != {"read_only", "ledger_row_count", "current_revision"}
        or payload["read_only"] is not True
        or isinstance(payload["ledger_row_count"], bool)
        or payload["ledger_row_count"] != 1
        or not isinstance(payload["current_revision"], str)
        or ALEMBIC_REVISION_PATTERN.fullmatch(payload["current_revision"]) is None
    ):
        return None
    return payload["current_revision"]


def verify_runtime(active: ActiveRecord) -> dict[str, Any]:
    release = Path(active.active_release_directory)
    manifest = read_env_file(release / "release-manifest.env")
    nginx_image = manifest.get("nginx_image")
    legacy_nginx = nginx_image is None
    if legacy_nginx:
        try:
            compose_lines = (
                (release / "docker/docker-compose.prod.yml")
                .read_text(encoding="utf-8")
                .splitlines()
            )
        except OSError as error:
            raise DeploymentError(
                "Legacy active nginx authority is unavailable."
            ) from error
        nginx_section = False
        nginx_images: list[str] = []
        for line in compose_lines:
            if re.fullmatch(r"  nginx:\s*", line):
                nginx_section = True
                continue
            if nginx_section and re.fullmatch(r"  [A-Za-z0-9_-]+:\s*", line):
                break
            match = re.fullmatch(r"    image:\s*([^\s#]+)\s*", line)
            if nginx_section and match:
                nginx_images.append(match.group(1))
        if len(nginx_images) != 1:
            raise DeploymentError("Legacy active nginx authority is ambiguous.")
        nginx_image = nginx_images[0]
    containers = {
        "pastexam-backend": manifest.get("backend_image"),
        "pastexam-frontend": manifest.get("frontend_image"),
        "pastexam-nginx": nginx_image,
    }
    if any(
        not isinstance(image, str)
        or (
            (name != "pastexam-nginx" or not legacy_nginx)
            and IMAGE_PATTERN.fullmatch(image) is None
        )
        for name, image in containers.items()
    ):
        raise DeploymentError("Active runtime image authority is incomplete.")
    process = subprocess.run(
        ["docker", "inspect", *containers],
        text=True,
        capture_output=True,
        check=False,
    )
    if process.returncode != 0:
        raise DeploymentError("Active runtime inspection failed.")
    try:
        inspected = json.loads(process.stdout)
    except json.JSONDecodeError as error:
        raise DeploymentError("Active runtime inspection is malformed.") from error
    if not isinstance(inspected, list) or len(inspected) != len(containers):
        raise DeploymentError("Active runtime inspection is incomplete.")
    evidence: dict[str, Any] = {}
    for item in inspected:
        if not isinstance(item, dict):
            raise DeploymentError("Active runtime inspection is malformed.")
        name = str(item.get("Name", "")).removeprefix("/")
        if name not in containers or name in evidence:
            raise DeploymentError("Active runtime container identity is unexpected.")
        config = item.get("Config")
        state = item.get("State")
        if not isinstance(config, dict) or not isinstance(state, dict):
            raise DeploymentError("Active runtime container evidence is incomplete.")
        labels = config.get("Labels")
        health = state.get("Health")
        health_status = health.get("Status") if isinstance(health, dict) else None
        if (
            config.get("Image") != containers[name]
            or not isinstance(labels, dict)
            or labels.get("com.docker.compose.project.working_dir")
            != active.active_release_directory
            or state.get("Status") != "running"
            or health_status not in (None, "healthy")
        ):
            raise DeploymentError("Active runtime disagrees with the canonical ledger.")
        restart_count = item.get("RestartCount")
        if (
            isinstance(restart_count, bool)
            or not isinstance(restart_count, int)
            or restart_count < 0
        ):
            raise DeploymentError("Active runtime restart evidence is malformed.")
        evidence[name] = {
            "id": str(item.get("Id", ""))[:12],
            "restart_count": restart_count,
            "health": health_status or "not-configured",
        }
    return evidence


def _render_env_file(existing: dict[str, str], active: ActiveRecord) -> bytes:
    values = dict(existing)
    values.update(
        {
            "release_sha": active.active_sha,
            "release_dir": active.active_release_directory,
            "activated_at": active.activated_at,
        }
    )
    required = {"release_sha", "release_dir", "activated_at"}
    if not required.issubset(values):
        raise DeploymentError("Current-release environment view is incomplete.")
    return "".join(f"{key}={value}\n" for key, value in values.items()).encode("utf-8")


def _atomic_symlink(path: Path, target: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.partial-{os.getpid()}")
    temporary.unlink(missing_ok=True)
    try:
        try:
            os.symlink(target, temporary, target_is_directory=True)
        except OSError as error:
            if os.name != "nt" or getattr(error, "winerror", None) != 1314:
                raise
            process = subprocess.run(
                ["cmd", "/d", "/c", "mklink", "/J", str(temporary), str(target)],
                text=True,
                capture_output=True,
                check=False,
            )
            if process.returncode != 0:
                raise DeploymentError(
                    "Cannot create the atomic compatibility link."
                ) from error
        try:
            os.replace(temporary, path)
        except PermissionError:
            if os.name != "nt" or not path.exists():
                raise
            os.rmdir(path)
            os.replace(temporary, path)
        _fsync_directory(path.parent)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise


def _require_sha(value: Any, *, label: str) -> str:
    if not isinstance(value, str) or SHA_PATTERN.fullmatch(value) is None:
        raise DeploymentError(f"{label} must be a lowercase 40-character SHA.")
    return value


def _require_digest(value: Any, *, label: str, optional: bool = False) -> str | None:
    if optional and value is None:
        return None
    if not isinstance(value, str) or DIGEST_PATTERN.fullmatch(value) is None:
        raise DeploymentError(f"{label} must be a lowercase SHA-256 digest.")
    return value


def _require_positive_int(value: Any, *, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise DeploymentError(f"{label} must be a positive integer.")
    return value


def _require_request_id(value: Any) -> str:
    if not isinstance(value, str) or REQUEST_ID_PATTERN.fullmatch(value) is None:
        raise DeploymentError("Request ID is malformed.")
    return value


def _require_revision(value: Any) -> str:
    if not isinstance(value, str) or REVISION_PATTERN.fullmatch(value) is None:
        raise DeploymentError("Database revision is malformed.")
    return value


def _require_timestamp(value: Any, *, label: str) -> str:
    if not isinstance(value, str):
        raise DeploymentError(f"{label} is malformed.")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as error:
        raise DeploymentError(f"{label} is malformed.") from error
    if parsed.tzinfo is None:
        raise DeploymentError(f"{label} must include a timezone.")
    return value


@dataclass(frozen=True)
class DeploymentConfig:
    state_root: Path = Path("/var/lib/pastexam-deployments")
    releases_root: Path = Path("/opt/pastexam-releases")
    active_link: Path = Path("/opt/pastexam-current")
    active_env: Path = Path("/opt/pastexam-current-release.env")
    mutation_lock: Path = Path("/run/lock/pastexam-production-activation.lock")
    engine_path: Path = Path("/usr/local/libexec/pastexam-activate-production-release")
    activation_contract_path: Path = Path(
        "/usr/local/libexec/pastexam-production-activation-contract.py"
    )
    backup_root: Path = Path("/opt/pastexam-backups")
    systemd_run: str = "systemd-run"
    systemctl: str = "systemctl"
    docker: str = "docker"
    internal_health_url: str = "http://127.0.0.1:8080/api/health"
    external_health_url: str = "https://physarchive.com/api/health"
    runtime_verification: bool = True

    @property
    def active_ledger(self) -> Path:
        return self.state_root / "active.json"

    @property
    def requests_dir(self) -> Path:
        return self.state_root / "requests"

    @property
    def receipts_dir(self) -> Path:
        return self.state_root / "receipts"


@dataclass(frozen=True)
class ActiveRecord:
    schema_version: int
    active_sha: str
    active_release_directory: str
    manifest_sha256: str
    activation_request_id: str | None
    activation_workflow: dict[str, int] | None
    activated_at: str
    database_revision: str
    previous_active_sha: str | None
    receipt_reference: str | None
    receipt_sha256: str | None

    def validate(self) -> ActiveRecord:
        if self.schema_version != 1:
            raise DeploymentError("Active ledger schema version is unsupported.")
        _require_sha(self.active_sha, label="Active SHA")
        release = Path(self.active_release_directory)
        if not release.is_absolute() or release.name != self.active_sha:
            raise DeploymentError("Active release directory is not exact-SHA-bound.")
        _require_digest(self.manifest_sha256, label="Manifest checksum")
        if self.activation_request_id is not None:
            _require_request_id(self.activation_request_id)
        if self.activation_workflow is not None:
            if set(self.activation_workflow) != {"run_id", "run_attempt"}:
                raise DeploymentError("Activation workflow provenance is malformed.")
            _require_positive_int(self.activation_workflow["run_id"], label="Run ID")
            _require_positive_int(
                self.activation_workflow["run_attempt"], label="Run attempt"
            )
        _require_timestamp(self.activated_at, label="Activation timestamp")
        _require_revision(self.database_revision)
        if self.previous_active_sha is not None:
            _require_sha(self.previous_active_sha, label="Previous active SHA")
        if (self.receipt_reference is None) != (self.receipt_sha256 is None):
            raise DeploymentError("Receipt reference and checksum must be paired.")
        if self.receipt_reference is not None:
            if not Path(self.receipt_reference).is_absolute():
                raise DeploymentError("Receipt reference must be absolute.")
            _require_digest(self.receipt_sha256, label="Receipt checksum")
        return self

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> ActiveRecord:
        if set(payload) != ACTIVE_KEYS:
            raise DeploymentError("The active ledger has an unexpected schema.")
        return cls(**payload).validate()


@dataclass(frozen=True)
class RequestContract:
    schema_version: int
    request_id: str
    operation: str
    target_sha: str
    source_ci_run_id: int
    source_ci_run_attempt: int
    workflow_run_id: int
    workflow_run_attempt: int

    def validate(self) -> RequestContract:
        if self.schema_version != 1:
            raise DeploymentError("Request schema version is unsupported.")
        _require_request_id(self.request_id)
        if self.operation not in {"activate", "rollback"}:
            raise DeploymentError("Request operation is unsupported.")
        _require_sha(self.target_sha, label="Target SHA")
        _require_positive_int(self.source_ci_run_id, label="Source CI run ID")
        _require_positive_int(self.source_ci_run_attempt, label="Source CI run attempt")
        _require_positive_int(self.workflow_run_id, label="Workflow run ID")
        _require_positive_int(self.workflow_run_attempt, label="Workflow run attempt")
        return self


_HELD_LOCKS: set[Path] = set()


class MutationLock(AbstractContextManager["MutationLock"]):
    def __init__(self, path: Path):
        self.path = path.resolve(strict=False)
        self._stream: Any = None

    def acquire(self) -> None:
        if self.path in _HELD_LOCKS:
            raise DeploymentError("Another production mutation is active.")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        stream = self.path.open("a+b")
        try:
            if os.name == "nt":
                import msvcrt

                stream.seek(0)
                if stream.tell() == 0 and stream.read(1) == b"":
                    stream.write(b"\0")
                    stream.flush()
                stream.seek(0)
                msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except (OSError, BlockingIOError) as error:
            stream.close()
            raise DeploymentError("Another production mutation is active.") from error
        _HELD_LOCKS.add(self.path)
        self._stream = stream

    def release(self) -> None:
        if self._stream is None:
            return
        try:
            if os.name == "nt":
                import msvcrt

                self._stream.seek(0)
                msvcrt.locking(self._stream.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl

                fcntl.flock(self._stream.fileno(), fcntl.LOCK_UN)
        finally:
            self._stream.close()
            self._stream = None
            _HELD_LOCKS.discard(self.path)

    def __enter__(self) -> Self:
        self.acquire()
        return self

    def __exit__(self, *args: object) -> None:
        self.release()


def _historical_identity(request: RequestContract) -> tuple[int, int]:
    request.validate()
    expected = HISTORICAL_TARGETS.get(request.target_sha)
    if (
        request.operation != "rollback"
        or not HISTORICAL_REQUEST.fullmatch(request.request_id)
        or not expected
        or request.source_ci_run_id != expected[0]
        or request.source_ci_run_attempt != 1
        or request.workflow_run_attempt != 1
    ):
        raise DeploymentError("Invalid historical rollback identity.")
    return expected[1], expected[2]


def _read_checkpoint(config: DeploymentConfig, path: Path, request_id: str) -> bytes:
    """Read a private operator file or its consumed copy without following links."""
    owner = 0 if config.runtime_verification else os.geteuid()
    try:
        parent = path.parent.stat()
        if (
            path.parent.resolve(strict=True) != path.parent
            or parent.st_uid != owner
            or stat.S_IMODE(parent.st_mode) != 0o700
        ):
            raise DeploymentError("Unsafe historical checkpoint directory.")
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        with os.fdopen(os.open(path, flags), "rb") as stream:
            info = os.fstat(stream.fileno())
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != owner
                or stat.S_IMODE(info.st_mode) != 0o600
                or info.st_nlink != 1
                or not 0 < info.st_size <= 16384
            ):
                raise DeploymentError("Unsafe historical checkpoint.")
            raw = stream.read(16385)
            if (
                len(raw) != info.st_size
                or not os.path.samestat(path.lstat(), info)
                or os.fstat(stream.fileno()).st_ctime_ns != info.st_ctime_ns
                or request_id != "history-" + hashlib.sha256(raw).hexdigest()
            ):
                raise DeploymentError("Historical checkpoint mismatch.")
            return raw
    except OSError as error:
        raise DeploymentError("Historical checkpoint unavailable.") from error


def _consume_checkpoint(path: Path, raw: bytes) -> None:
    # A partial write also consumes the identity. Never replace a spent permit.
    try:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(fd)
        _fsync_directory(path.parent)
    except OSError as error:
        raise DeploymentError("Cannot reserve historical request.") from error


def _check_historical_time(statement: dict[str, Any]) -> None:
    if not statement["issued_at"] <= time.time() < statement["expires_at"]:
        raise DeploymentError("Historical authorization is not current.")


def _historical_statement(
    raw: bytes, request: RequestContract, active: ActiveRecord, candidate: dict[str, Any]
) -> dict[str, Any]:
    """Bind every field by comparing exact canonical bytes, including types and LF."""
    activation, _ = _historical_identity(request)
    try:
        data = json.loads(raw.decode("ascii"))
        if not isinstance(data, dict):
            raise ValueError
        actor, issued = data.get("actor"), data.get("issued_at")
        if (
            not isinstance(actor, str)
            or not re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,37}[a-zA-Z0-9])?", actor)
            or "--" in actor
            or type(issued) is not int or issued < 1
        ):
            raise ValueError
    except (ValueError, RecursionError) as error:
        raise DeploymentError("Malformed historical checkpoint.") from error
    for key in ("policy_sha256", "evidence_sha256", "activation_receipt_sha256", "package_sha256"):
        _require_digest(data.get(key), label=key)
    _require_sha(data.get("main_sha"), label="Historical workflow authority")
    _require_digest(active.receipt_sha256, label="Current receipt")
    expected = {
        "schema_version": 1, "scope": "production-historical-rollback-v1",
        "repository": "NTHU-Physics-SA-IT/PhysArchive",
        "main_sha": data["main_sha"], "actor": actor, "policy_sha256": data["policy_sha256"],
        "issued_at": issued, "expires_at": issued + 1800,
        "active_sha": active.active_sha, "active_receipt_sha256": active.receipt_sha256,
        "target_sha": request.target_sha, "source_ci_run_id": request.source_ci_run_id,
        "source_ci_run_attempt": 1, "database_revision": active.database_revision,
        "manifest_sha256": candidate["manifest_sha256"],
        "candidate_receipt_sha256": candidate["candidate_receipt_sha256"],
        "package_sha256": data["package_sha256"], "image_digests": candidate["image_digests"],
        "activation_request_id": f"activation-{activation}",
        "activation_receipt_sha256": data["activation_receipt_sha256"],
        "evidence_sha256": data["evidence_sha256"],
        "original_ci_artifacts_available": False, "original_archive_verified": False,
    }
    if raw != _canonical_json(expected):
        raise DeploymentError("Historical authorization disagrees with retained state.")
    return expected


def _historical_fields(actual: dict[str, Any], expected: dict[str, Any]) -> None:
    if (
        not expected.keys() <= actual.keys()
        or _canonical_json({key: actual[key] for key in expected}) != _canonical_json(expected)
    ):
        raise DeploymentError("Historical receipt or request mismatch.")


def _inspect_retained_images(docker: str, release: Path) -> None:
    # Exact local registry digest references only. No pull or container start.
    manifest = read_env_file(release / "release-manifest.env")
    for component in ("frontend", "backend", "nginx"):
        name = manifest.get(f"{component}_image", "")
        if not IMAGE_PATTERN.fullmatch(name):
            raise DeploymentError("Historical image is not pinned.")
        tag, digest = name.split("@")
        reference = tag.rsplit(":", 1)[0] + "@" + digest
        try:
            result = subprocess.run(
                [docker, "image", "inspect", "--format", "{{.Os}}/{{.Architecture}}",
                 "--", reference],
                text=True, capture_output=True, check=False, timeout=10,
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            raise DeploymentError("Historical image inspection unavailable.") from error
        if result.returncode != 0 or result.stdout.strip() != "linux/amd64":
            raise DeploymentError("Missing or incompatible retained image.")


class DeploymentStore:
    def __init__(self, config: DeploymentConfig):
        self.config = config

    def initialize(self) -> None:
        for directory in (
            self.config.state_root,
            self.config.requests_dir,
            self.config.receipts_dir,
        ):
            directory.mkdir(parents=True, exist_ok=True, mode=0o700)
            try:
                directory.chmod(0o700)
            except OSError:
                if os.name != "nt":
                    raise

    def load_active(self) -> ActiveRecord:
        return ActiveRecord.from_dict(
            _load_json(self.config.active_ledger, label="active ledger")
        )

    def _verify_active_artifacts(self, active: ActiveRecord) -> None:
        active.validate()
        release = Path(active.active_release_directory)
        manifest = release / "release-manifest.env"
        marker = release / ".activated"
        if not release.is_dir() or not manifest.is_file() or not marker.is_file():
            raise DeploymentError("Active release evidence is incomplete.")
        if sha256_file(manifest) != active.manifest_sha256:
            raise DeploymentError("Active release manifest checksum disagrees.")
        try:
            marker_value = marker.read_text(encoding="utf-8").strip()
        except OSError as error:
            raise DeploymentError("Cannot read active release marker.") from error
        if marker_value != active.manifest_sha256:
            raise DeploymentError("Active release marker disagrees.")
        if active.receipt_reference is not None:
            receipt = Path(active.receipt_reference)
            if not receipt.is_file() or sha256_file(receipt) != active.receipt_sha256:
                raise DeploymentError("Active deployment receipt disagrees.")

    def _write_compatibility_views(self, active: ActiveRecord) -> None:
        existing = read_env_file(self.config.active_env)
        atomic_write_bytes(self.config.active_env, _render_env_file(existing, active))
        _atomic_symlink(self.config.active_link, Path(active.active_release_directory))

    def verify_active_views(self, active: ActiveRecord) -> None:
        self._verify_active_artifacts(active)
        try:
            linked = self.config.active_link.resolve(strict=True)
        except OSError as error:
            raise DeploymentError(
                "Active compatibility link is unavailable."
            ) from error
        if linked != Path(active.active_release_directory).resolve(strict=True):
            raise DeploymentError(
                "Active compatibility link disagrees with the ledger."
            )
        values = read_env_file(self.config.active_env)
        if (
            values.get("release_sha") != active.active_sha
            or values.get("release_dir") != active.active_release_directory
        ):
            raise DeploymentError("Active environment view disagrees with the ledger.")

    def seed_active(self, active: ActiveRecord) -> None:
        self.initialize()
        if self.config.active_ledger.exists():
            existing = self.load_active()
            if existing != active:
                raise DeploymentError(
                    "Refusing to overwrite an existing active ledger."
                )
            self._verify_active_artifacts(existing)
            self._write_compatibility_views(existing)
            return
        self._verify_active_artifacts(active)
        atomic_write_json(self.config.active_ledger, asdict(active))
        self._write_compatibility_views(active)

    def _request_path(self, request_id: str) -> Path:
        _require_request_id(request_id)
        return self.config.requests_dir / f"{request_id}.json"

    def load_request(self, request_id: str) -> dict[str, Any]:
        payload = _load_json(self._request_path(request_id), label="deployment request")
        if set(payload) != REQUEST_STATE_KEYS:
            raise DeploymentError("Deployment request has an unexpected schema.")
        self._validate_request_payload(payload)
        return payload

    @staticmethod
    def _contract_payload(request: RequestContract) -> dict[str, Any]:
        request.validate()
        return asdict(request)

    @staticmethod
    def _validate_request_payload(payload: dict[str, Any]) -> None:
        contract = RequestContract(
            **{key: payload[key] for key in REQUEST_CONTRACT_KEYS}
        ).validate()
        if payload["state"] not in LEGAL_TRANSITIONS:
            raise DeploymentError("Deployment request state is unsupported.")
        if not isinstance(payload["phase"], str) or not payload["phase"]:
            raise DeploymentError("Deployment request phase is malformed.")
        _require_sha(payload["previous_active_sha"], label="Previous active SHA")
        _require_timestamp(payload["created_at"], label="Created timestamp")
        _require_timestamp(payload["updated_at"], label="Updated timestamp")
        if not isinstance(payload["worker_dispatched"], bool):
            raise DeploymentError("Worker dispatch state is malformed.")
        expected_unit = f"pastexam-deployment-{contract.request_id}.service"
        if payload["worker_unit"] != expected_unit:
            raise DeploymentError("Worker unit identity is malformed.")
        failure = payload["failure"]
        if failure is not None and (
            not isinstance(failure, dict)
            or set(failure) != {"code", "message"}
            or not all(
                isinstance(failure[key], str) and failure[key] for key in failure
            )
        ):
            raise DeploymentError("Deployment request failure is malformed.")
        if (payload["receipt_reference"] is None) != (
            payload["receipt_sha256"] is None
        ):
            raise DeploymentError("Deployment request receipt evidence is incomplete.")
        if payload["receipt_sha256"] is not None:
            _require_digest(payload["receipt_sha256"], label="Receipt checksum")

    def prepare_request(
        self, request: RequestContract, *, previous_active_sha: str
    ) -> tuple[dict[str, Any], bool]:
        self.initialize()
        contract = self._contract_payload(request)
        _require_sha(previous_active_sha, label="Previous active SHA")
        path = self._request_path(request.request_id)
        if path.exists():
            existing = self.load_request(request.request_id)
            observed_contract = {key: existing[key] for key in REQUEST_CONTRACT_KEYS}
            if (
                observed_contract != contract
                or existing["previous_active_sha"] != previous_active_sha
            ):
                raise DeploymentError(
                    "Request ID was reused with different immutable input."
                )
            return existing, False
        now = utc_now()
        payload = {
            **contract,
            "state": "PREPARED",
            "phase": "prepared",
            "previous_active_sha": previous_active_sha,
            "created_at": now,
            "updated_at": now,
            "worker_dispatched": False,
            "worker_unit": f"pastexam-deployment-{request.request_id}.service",
            "failure": None,
            "receipt_reference": None,
            "receipt_sha256": None,
        }
        self._validate_request_payload(payload)
        atomic_write_json(path, payload)
        return payload, True

    def _write_request(self, payload: dict[str, Any]) -> dict[str, Any]:
        self._validate_request_payload(payload)
        atomic_write_json(self._request_path(payload["request_id"]), payload)
        return payload

    def mark_worker_dispatched(self, request_id: str) -> dict[str, Any]:
        payload = self.load_request(request_id)
        if payload["state"] in TERMINAL_STATES:
            return payload
        payload["worker_dispatched"] = True
        payload["updated_at"] = utc_now()
        return self._write_request(payload)

    def mark_recoverable(
        self, request_id: str, *, phase: str, code: str, message: str
    ) -> dict[str, Any]:
        payload = self.load_request(request_id)
        if payload["state"] not in {"ACTIVATING", "ROLLING_BACK"}:
            raise DeploymentError("Only an in-progress request can be recoverable.")
        payload.update(
            {
                "phase": phase,
                "updated_at": utc_now(),
                "failure": {"code": code, "message": message},
            }
        )
        return self._write_request(payload)

    def transition(
        self,
        request_id: str,
        new_state: str,
        *,
        phase: str,
        failure: dict[str, str] | None = None,
        receipt_reference: str | None = None,
        receipt_sha256: str | None = None,
    ) -> dict[str, Any]:
        payload = self.load_request(request_id)
        current = payload["state"]
        if new_state not in LEGAL_TRANSITIONS[current]:
            raise DeploymentError(
                f"Illegal request transition: {current} -> {new_state}."
            )
        if new_state == "FAILED" and failure is None:
            raise DeploymentError(
                "Failed transition requires sanitized failure evidence."
            )
        if new_state != "FAILED" and failure is not None:
            raise DeploymentError("Failure evidence is valid only for FAILED state.")
        if (receipt_reference is None) != (receipt_sha256 is None):
            raise DeploymentError("Receipt evidence must be complete.")
        payload.update(
            {
                "state": new_state,
                "phase": phase,
                "updated_at": utc_now(),
                "failure": failure,
                "receipt_reference": receipt_reference,
                "receipt_sha256": receipt_sha256,
            }
        )
        return self._write_request(payload)

    def begin_activation_reconciliation(self, request_id: str) -> dict[str, Any]:
        payload = self.load_request(request_id)
        if (
            payload["state"] != "FAILED"
            or payload["operation"] != "activate"
            or payload["phase"] != "activation"
            or payload["failure"]
            != {
                "code": "activation-failed",
                "message": "Canonical ledger database revision disagrees.",
            }
        ):
            raise DeploymentError(
                "Request is not an externally migrated activation finalization failure."
            )
        payload.update(
            {
                "state": "ACTIVATING",
                "phase": "finalization-reconciliation",
                "updated_at": utc_now(),
                "failure": None,
            }
        )
        return self._write_request(payload)

    def finalize_active(self, request_id: str, active: ActiveRecord) -> None:
        request = self.load_request(request_id)
        if request["state"] != "ACTIVATING":
            raise DeploymentError(
                "Only an activating request may finalize active state."
            )
        if request["target_sha"] != active.active_sha:
            raise DeploymentError("Active record target disagrees with the request.")
        self._verify_active_artifacts(active)
        atomic_write_json(self.config.active_ledger, asdict(active.validate()))
        self._write_compatibility_views(active)
        self.transition(
            request_id,
            "ACTIVE",
            phase="finalized",
            receipt_reference=active.receipt_reference,
            receipt_sha256=active.receipt_sha256,
        )

    def finalize_rollback(self, request_id: str, active: ActiveRecord) -> None:
        request = self.load_request(request_id)
        if request["state"] != "ROLLING_BACK":
            raise DeploymentError(
                "Only a rolling-back request may finalize active state."
            )
        if request["target_sha"] != active.active_sha:
            raise DeploymentError("Rollback active target disagrees with the request.")
        self._verify_active_artifacts(active)
        atomic_write_json(self.config.active_ledger, asdict(active.validate()))
        self._write_compatibility_views(active)
        self.transition(
            request_id,
            "ROLLED_BACK",
            phase="finalized",
            receipt_reference=active.receipt_reference,
            receipt_sha256=active.receipt_sha256,
        )

    def reconcile_committed_finalization(
        self, request_id: str, active: ActiveRecord, *, rollback: bool
    ) -> dict[str, Any]:
        request = self.load_request(request_id)
        expected_state = "ROLLING_BACK" if rollback else "ACTIVATING"
        if request["state"] != expected_state:
            raise DeploymentError("Committed finalization request state disagrees.")
        receipt = self.config.receipts_dir / f"{request_id}.json"
        if (
            active.active_sha != request["target_sha"]
            or active.previous_active_sha != request["previous_active_sha"]
            or active.activation_request_id != request_id
            or active.activation_workflow != {
                "run_id": request["workflow_run_id"],
                "run_attempt": request["workflow_run_attempt"],
            }
            or active.receipt_reference != str(receipt)
            or receipt.is_symlink()
            or not request["worker_dispatched"]
        ):
            raise DeploymentError("Committed finalization authority disagrees.")
        self._verify_active_artifacts(active)
        self._write_compatibility_views(active)
        return self.transition(
            request_id,
            "ROLLED_BACK" if rollback else "ACTIVE",
            phase="finalized-recovery",
            receipt_reference=active.receipt_reference,
            receipt_sha256=active.receipt_sha256,
        )


class DeploymentController:
    def __init__(
        self,
        config: DeploymentConfig,
        *,
        dispatch_worker: Callable[..., None] | None = None,
    ):
        self.config = config
        self.store = DeploymentStore(config)
        self.dispatch_worker = dispatch_worker or self._systemd_dispatch

    def _verify_runtime(self, active: ActiveRecord) -> dict[str, Any]:
        if not self.config.runtime_verification:
            return {}
        return verify_runtime(active)

    def _verify_current_health(self) -> None:
        if not self.config.runtime_verification:
            return
        for url in (self.config.internal_health_url, self.config.external_health_url):
            try:
                process = subprocess.run(
                    [
                        "curl",
                        "--fail",
                        "--silent",
                        "--show-error",
                        "--connect-timeout",
                        "5",
                        "--max-time",
                        "10",
                        url,
                    ],
                    text=True,
                    capture_output=True,
                    check=False,
                    timeout=15,
                )
            except (OSError, subprocess.TimeoutExpired) as error:
                raise DeploymentError(
                    "Candidate runtime health is unavailable."
                ) from error
            if process.returncode != 0:
                raise DeploymentError("Candidate runtime health is not green.")

    def _require_no_newer_request(self, request: dict[str, Any]) -> None:
        for path in self.config.requests_dir.glob("*.json"):
            if path.is_symlink() or not path.is_file():
                raise DeploymentError("Deployment request inventory is unsafe.")
            other_id = path.stem
            if REQUEST_ID_PATTERN.fullmatch(other_id) is None:
                continue
            if other_id == request["request_id"]:
                continue
            other = self.store.load_request(other_id)
            other_created = datetime.fromisoformat(
                other["created_at"].replace("Z", "+00:00")
            )
            request_created = datetime.fromisoformat(
                request["created_at"].replace("Z", "+00:00")
            )
            if other_created >= request_created:
                raise DeploymentError(
                    "A newer production deployment request supersedes reconciliation."
                )

    @staticmethod
    def _expected_candidate_revision(candidate: dict[str, Any]) -> str:
        expected, _ = _candidate_migration_graph(Path(candidate["release_directory"]))
        return expected

    def _validate_engine_database_authority(
        self,
        evidence: dict[str, Any],
        candidate: dict[str, Any],
        active: ActiveRecord,
        *,
        rollback: bool,
    ) -> str:
        revision = _require_revision(evidence["database_revision_after"])
        if rollback:
            if revision != active.database_revision:
                raise DeploymentError(
                    "Canonical ledger database revision disagrees."
                )
            return revision
        if revision != self._expected_candidate_revision(candidate):
            raise DeploymentError(
                "Engine database revision is not the candidate repository head."
            )
        return revision

    def status(self) -> dict[str, Any]:
        active = self.store.load_active()
        self.store.verify_active_views(active)
        runtime = self._verify_runtime(active)
        return {"schema_version": 1, "active": asdict(active), "runtime": runtime}

    def _observation_evidence(
        self,
        active: ActiveRecord,
        candidate: dict[str, Any],
        *,
        failed_stage: str | None = None,
    ) -> dict[str, Any]:
        if failed_stage is not None and failed_stage not in ACTIVATION_FAILURE_STAGES:
            raise DeploymentError("Observation failure stage is unsupported.")
        release = Path(candidate["release_directory"])
        expected, graph = _candidate_migration_graph(release)
        current = _live_database_revision(docker=self.config.docker)
        delta = (
            _migration_delta(current, expected, graph) if current is not None else None
        )
        evidence = {
            "schema_version": 1,
            "current_active_sha": active.active_sha,
            "db_current_revision": current,
            "expected_revision": expected,
            "migration_delta": delta,
            "schema_match": current == expected if current is not None else None,
            "failed_stage": failed_stage,
        }
        if set(evidence) != OBSERVATION_KEYS:
            raise DeploymentError("Observation evidence schema is invalid.")
        return evidence

    def observe(self, target_sha: str, request: RequestContract) -> dict[str, Any]:
        active = self.store.load_active()
        self.store.verify_active_views(active)
        self._verify_runtime(active)
        candidate = verify_candidate(
            self.config, target_sha, request, allow_activated=True
        )
        return self._observation_evidence(active, candidate)

    def diagnose_class_zero(
        self, target_sha: str, request: RequestContract
    ) -> dict[str, Any]:
        """Return one exact-authority, sanitized Class-0 diagnostic."""
        active = self.store.load_active()
        self.store.verify_active_views(active)
        self._verify_runtime(active)
        candidate = verify_candidate(
            self.config, target_sha, request, allow_activated=True
        )
        expected_revision = self._expected_candidate_revision(candidate)
        with tempfile.TemporaryDirectory(prefix="pastexam-class-zero-") as temporary:
            unvalidated = Path(temporary) / "diagnostic.unvalidated.json"
            validated = Path(temporary) / "diagnostic.json"
            environment = {
                "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                "PRODUCTION_DEPLOY_ENABLED": "true",
                "ACTIVATION_CONFIRMATION": "activate-reviewed-production-release",
                "ACTIVATION_CLASS_ZERO_DIAGNOSTIC_ONLY": "true",
                "RELEASE_DIRECTORY": candidate["release_directory"],
                "RELEASE_MANIFEST": str(
                    Path(candidate["release_directory"]) / "release-manifest.env"
                ),
                "RELEASE_MANIFEST_SHA256": candidate["manifest_sha256"],
                "INTERNAL_HEALTH_URL": self.config.internal_health_url,
                "EXTERNAL_HEALTH_URL": self.config.external_health_url,
                "ACTIVATION_TARGET_SHA": target_sha,
                "ACTIVATION_SOURCE_CI_RUN_ID": str(request.source_ci_run_id),
                "ACTIVATION_SOURCE_CI_RUN_ATTEMPT": str(
                    request.source_ci_run_attempt
                ),
                "ACTIVATION_CURRENT_ACTIVE_SHA": active.active_sha,
                "ACTIVATION_EXPECTED_REVISION": expected_revision,
            }
            try:
                process = subprocess.run(
                    [str(self.config.engine_path)],
                    text=True,
                    capture_output=True,
                    check=False,
                    env=environment,
                    timeout=240,
                )
            except (OSError, subprocess.TimeoutExpired) as error:
                raise DeploymentError(
                    "The Class-0 diagnostic probe failed closed."
                ) from error
            if (
                process.returncode != 0
                or len(process.stdout.encode("utf-8")) > 64 * 1024
            ):
                raise DeploymentError("The Class-0 diagnostic probe failed closed.")
            unvalidated.write_text(process.stdout, encoding="utf-8")
            validation = subprocess.run(
                [
                    "python3",
                    str(self.config.activation_contract_path),
                    "validate-class-zero-diagnostic",
                    "--input",
                    str(unvalidated),
                    "--output",
                    str(validated),
                ],
                text=True,
                capture_output=True,
                check=False,
                timeout=15,
            )
            if validation.returncode != 0:
                raise DeploymentError(
                    "The Class-0 diagnostic contract failed closed."
                )
            payload = json.loads(
                validated.read_text(encoding="utf-8"),
                object_pairs_hook=_reject_duplicate_keys,
            )
        if (
            payload.get("target_sha") != target_sha
            or payload.get("source_ci_run_id") != request.source_ci_run_id
            or payload.get("source_ci_run_attempt")
            != request.source_ci_run_attempt
            or payload.get("current_active_sha") != active.active_sha
            or payload.get("expected_revision") != expected_revision
        ):
            raise DeploymentError("Class-0 diagnostic authority disagrees.")
        return payload

    def _systemd_dispatch(
        self, request_id: str, *, rollback: bool = False, finalize_only: bool = False
    ) -> None:
        unit = f"pastexam-deployment-{request_id}"
        command = [
            self.config.systemd_run,
            "--unit",
            unit,
            "--collect",
            "--no-block",
            "--property=Type=oneshot",
            "--property=Restart=no",
            str(Path(__file__).resolve()),
            "rollback-worker" if rollback else "worker",
            request_id,
        ]
        if finalize_only:
            command.append("--finalize-only")
        process = subprocess.run(command, text=True, capture_output=True, check=False)
        if process.returncode != 0:
            raise DeploymentError("The host deployment worker could not be dispatched.")

    def _worker_is_active(self, request_id: str) -> bool:
        unit = f"pastexam-deployment-{request_id}.service"
        # A oneshot can be executing while is-active reports "activating".
        # Treat the unit as busy until --collect has actually unloaded it.
        try:
            state = subprocess.run(
                [self.config.systemctl, "show", "--property=LoadState",
                 "--property=ActiveState", unit],
                text=True, capture_output=True, check=False, timeout=5,
            )
        except (OSError, UnicodeError, subprocess.TimeoutExpired):
            return True
        return not (
            state.returncode == 0
            and not state.stderr
            and sorted(state.stdout.splitlines()) == [
                "ActiveState=inactive", "LoadState=not-found"
            ]
        )

    def start(
        self,
        request: RequestContract,
        *,
        candidate_verifier: Callable[[str, RequestContract], dict[str, Any]]
        | None = None,
    ) -> dict[str, Any]:
        request.validate()
        if request.operation != "activate" or request.request_id.startswith("history-"):
            raise DeploymentError("Normal start requires an activation request.")
        active = self.store.load_active()
        self.store.verify_active_views(active)
        self._verify_runtime(active)
        if request.target_sha == active.active_sha:
            verifier = candidate_verifier or (
                lambda target, contract: verify_candidate(
                    self.config, target, contract, allow_activated=True
                )
            )
        else:
            verifier = candidate_verifier or self.preflight
        verifier(request.target_sha, request)
        prepared, created = self.store.prepare_request(
            request, previous_active_sha=active.active_sha
        )
        if not created:
            return prepared
        if request.target_sha == active.active_sha:
            self.store.transition(
                request.request_id, "ACTIVATING", phase="already-active"
            )
            result = self.store.transition(
                request.request_id,
                "ACTIVE",
                phase="ALREADY_ACTIVE",
                receipt_reference=active.receipt_reference,
                receipt_sha256=active.receipt_sha256,
            )
            return result
        return self._dispatch_initial(request)

    def preflight(self, target_sha: str, request: RequestContract) -> dict[str, Any]:
        active = self.store.load_active()
        self.store.verify_active_views(active)
        self._verify_runtime(active)
        candidate = verify_candidate(
            self.config,
            target_sha,
            request,
            allow_activated=request.operation == "rollback",
        )
        with tempfile.TemporaryDirectory(prefix="pastexam-preflight-") as temporary:
            failure_path = Path(temporary) / "failure.json"
            environment = {
                "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                "PRODUCTION_DEPLOY_ENABLED": "true",
                "ACTIVATION_CONFIRMATION": "activate-reviewed-production-release",
                "ACTIVATION_PREFLIGHT_ONLY": "true",
                "RELEASE_DIRECTORY": candidate["release_directory"],
                "RELEASE_MANIFEST": str(
                    Path(candidate["release_directory"]) / "release-manifest.env"
                ),
                "RELEASE_MANIFEST_SHA256": candidate["manifest_sha256"],
                "INTERNAL_HEALTH_URL": self.config.internal_health_url,
                "EXTERNAL_HEALTH_URL": self.config.external_health_url,
                "ACTIVATION_FAILURE_EVIDENCE_PATH": str(failure_path),
                "ACTIVATION_REQUEST_ID": "preflight-only",
                "ACTIVATION_TARGET_SHA": target_sha,
            }
            process = subprocess.run(
                [str(self.config.engine_path)],
                text=True,
                capture_output=True,
                check=False,
                env=environment,
            )
            if process.returncode != 0:
                failure = self._load_engine_failure_evidence_path(
                    failure_path,
                    {
                        "request_id": "preflight-only",
                        "target_sha": target_sha,
                    },
                    expected_exit_code=process.returncode,
                )
                evidence = None
                try:
                    evidence = self._observation_evidence(
                        active,
                        candidate,
                        failed_stage=failure["stage"] if failure is not None else None,
                    )
                except DeploymentError:
                    pass
                raise PreflightFailure(evidence)
        return candidate

    def _historical_copy(self, request: RequestContract) -> Path:
        _historical_identity(request)
        return self.config.requests_dir / f"{request.request_id}.checkpoint"

    def _verify_historical_records(
        self, request: RequestContract, active: ActiveRecord,
        candidate: dict[str, Any], statement: dict[str, Any],
    ) -> None:
        activation, attempt = _historical_identity(request)
        rid = statement["activation_request_id"]
        receipt_path = self.config.receipts_dir / f"{rid}.json"
        release = Path(candidate["release_directory"])
        marker = release / ".activated"
        if (
            active.active_sha == request.target_sha
            or active.previous_active_sha != request.target_sha
            or active.receipt_reference != str(
                self.config.receipts_dir / f"{active.activation_request_id}.json"
            )
            or release.is_symlink()
            or receipt_path.is_symlink()
            or not receipt_path.is_file()
            or sha256_file(receipt_path) != statement["activation_receipt_sha256"]
            or marker.is_symlink() or not marker.is_file()
            or marker.stat().st_nlink != 1 or marker.stat().st_size != 65
            or marker.read_bytes() != (statement["manifest_sha256"] + "\n").encode()
        ):
            raise DeploymentError("Historical release evidence is incomplete.")
        current = _load_json(Path(active.receipt_reference), label="current activation")
        _historical_fields(current, {
            "schema_version": 1, "request_id": active.activation_request_id,
            "resulting_active_sha": active.active_sha, "target_sha": active.active_sha,
            "previous_active_sha": request.target_sha,
            "release_manifest_sha256": active.manifest_sha256,
            "database_revision_after": active.database_revision,
        })
        if (current.get("kind"), current.get("outcome")) not in (
            ("production-activation", "active"), ("production-rollback", "rolled-back")
        ):
            raise DeploymentError("Historical current receipt outcome disagrees.")
        candidate_record = _load_json(release / "candidate-receipt.json", label="retained candidate")
        _historical_fields(read_env_file(release / "release-manifest.env"), {
            "source_archive_sha256": statement["package_sha256"],
            "release_files_sha256": candidate_record["release_files_sha256"],
            "workflow_run_id": str(request.source_ci_run_id), "workflow_run_attempt": "1",
        })
        _historical_fields(candidate_record, {
            "workflow_run_id": request.source_ci_run_id, "workflow_run_attempt": 1,
            "source_ci_run_id": request.source_ci_run_id, "source_ci_run_attempt": 1,
            "package_sha256": statement["package_sha256"], "image_digests": statement["image_digests"],
        })
        retained = self.store.load_request(rid)
        identity = {
            "schema_version": 1, "request_id": rid, "target_sha": request.target_sha,
            "source_ci_run_id": request.source_ci_run_id, "source_ci_run_attempt": 1,
        }
        _historical_fields(retained, {
            **identity, "operation": "activate", "state": "ACTIVE", "phase": "finalized",
            "failure": None, "workflow_run_id": activation, "workflow_run_attempt": attempt,
            "receipt_reference": str(receipt_path), "receipt_sha256": statement["activation_receipt_sha256"],
        })
        _historical_fields(_load_json(receipt_path, label="historical activation"), {
            **identity, "kind": "production-activation", "outcome": "active",
            "github_environment": "production", "resulting_active_sha": request.target_sha,
            "activation_workflow_run_id": activation, "activation_workflow_run_attempt": attempt,
            "previous_active_sha": retained["previous_active_sha"],
            "candidate_receipt_sha256": statement["candidate_receipt_sha256"],
            "release_manifest_sha256": statement["manifest_sha256"],
            "image_digests": statement["image_digests"],
            "database_revision_before": active.database_revision,
            "database_revision_after": active.database_revision,
            "migration_risk_class": 0, "health_outcome": "green",
            "critical_error_count": 0, "restart_stability": "stable",
        })

    def _verify_historical(
        self, request: RequestContract, active: ActiveRecord, candidate: dict[str, Any],
        *, worker: bool = False, finalizing: bool = False,
    ) -> bytes:
        sealed = self._historical_copy(request)
        live = self.config.state_root / "historical-rollback.json"
        if not worker:
            for path in (
                sealed, self.store._request_path(request.request_id),
                self._engine_evidence_path(request.request_id),
                self._engine_failure_evidence_path(request.request_id),
                self.config.receipts_dir / f"{request.request_id}.json",
            ):
                if path.exists() or path.is_symlink():
                    raise DeploymentError("Historical request already consumed.")
        raw = _read_checkpoint(self.config, sealed if worker else live, request.request_id)
        statement = _historical_statement(raw, request, active, candidate)
        if not finalizing:
            _check_historical_time(statement)
        try:
            self._verify_historical_records(request, active, candidate, statement)
        except OSError as error:
            raise DeploymentError("Historical release evidence unavailable.") from error
        if self._expected_candidate_revision(candidate) != active.database_revision:
            raise DeploymentError("Historical migration head disagrees.")
        if not finalizing:
            _inspect_retained_images(self.config.docker, Path(candidate["release_directory"]))
            if _live_database_revision(docker=self.config.docker) != active.database_revision:
                raise DeploymentError("Live database does not match the historical ledger.")
            if active != self.store.load_active():
                raise DeploymentError("Historical predecessor changed.")
            self.store.verify_active_views(active)
            # Reopen the live root checkpoint after slow local queries. The
            # consumed copy alone never gives permission to invoke an engine.
            if _read_checkpoint(self.config, live, request.request_id) != raw:
                raise DeploymentError("Historical checkpoint changed.")
            _check_historical_time(statement)
        return raw

    def _historical_inputs(self, request: RequestContract) -> tuple[ActiveRecord, bytes]:
        _historical_identity(request)
        active = self.store.load_active()
        self.store.verify_active_views(active)
        self._verify_runtime(active)
        candidate = verify_candidate(self.config, request.target_sha, request, allow_activated=True)
        return active, self._verify_historical(request, active, candidate)

    def historical_check(self, request: RequestContract) -> dict[str, Any]:
        self._historical_inputs(request)
        return {"schema_version": 1, "request_id": request.request_id, "outcome": "historical-match"}

    def historical_start(self, request: RequestContract) -> dict[str, Any]:
        self.historical_check(request)
        # Preserve normal Class 0 preflight. It owns its own lock, so repeat
        # every independent check under the controller lock afterwards.
        self.preflight(request.target_sha, request)
        with MutationLock(self.config.mutation_lock):
            active, raw = self._historical_inputs(request)
            _consume_checkpoint(self._historical_copy(request), raw)
            _, created = self.store.prepare_request(request, previous_active_sha=active.active_sha)
            if not created:
                raise DeploymentError("Historical request already consumed.")
        return self._dispatch_initial(request)

    def rollback_start(self, request: RequestContract) -> dict[str, Any]:
        request.validate()
        if (
            request.operation != "rollback" or request.request_id.startswith("history-")
            or request.target_sha in HISTORICAL_TARGETS
        ):
            raise DeploymentError("Rollback start requires a rollback request.")
        active = self.store.load_active()
        self.store.verify_active_views(active)
        if active.previous_active_sha != request.target_sha:
            raise DeploymentError(
                "Rollback target is not the canonical previous active SHA."
            )
        self.preflight(request.target_sha, request)
        prepared, created = self.store.prepare_request(
            request, previous_active_sha=active.active_sha
        )
        if not created:
            return prepared
        return self._dispatch_initial(request)

    def _dispatch_initial(self, request: RequestContract) -> dict[str, Any]:
        rid = request.request_id
        try:
            if request.operation == "rollback":
                self.dispatch_worker(rid, rollback=True)
            else:
                self.dispatch_worker(rid)
        except DeploymentError as error:
            # A late launcher error must not overwrite an acknowledged worker.
            with MutationLock(self.config.mutation_lock):
                pending = self.store.load_request(rid)
                if pending["state"] == "PREPARED" and not pending["worker_dispatched"]:
                    self.store.transition(
                        rid, "FAILED", phase="dispatch",
                        failure={"code": "worker-dispatch-failed", "message": str(error)},
                    )
            raise
        # Only the worker acknowledges dispatch, under the mutation lock.
        return self.store.load_request(rid)

    def _check_uncommitted_resume(
        self, request_id: str, request: dict[str, Any], active: ActiveRecord
    ) -> None:
        # A full disk can prevent even the retry marker from being committed.
        # Never schedule a retry on the strength of the phase or marker alone.
        with MutationLock(self.config.mutation_lock):
            rollback = request["operation"] == "rollback"
            if (
                self.store.load_request(request_id) != request
                or self.store.load_active() != active
                or active.active_sha != request["previous_active_sha"]
                or (rollback and active.previous_active_sha != request["target_sha"])
            ):
                raise DeploymentError("Request or predecessor changed before recovery.")
            self.store.verify_active_views(active)
            contract = RequestContract(**{key: request[key] for key in REQUEST_CONTRACT_KEYS})
            candidate = verify_candidate(
                self.config, contract.target_sha, contract, allow_activated=True
            )
            if request_id.startswith("history-"):
                _historical_identity(contract)
                self._verify_historical(contract, active, candidate, worker=True, finalizing=True)
            evidence = self._load_engine_evidence(request, candidate)
            self._validate_engine_database_authority(evidence, candidate, active, rollback=rollback)
            self._check_completion(request, active, candidate, evidence)

    def resume(self, request_id: str) -> dict[str, Any]:
        request = self.store.load_request(request_id)
        rollback = request["operation"] == "rollback"
        historical = request_id.startswith("history-")
        if (
            request["request_id"] != request_id
            or request["state"] != ("ROLLING_BACK" if rollback else "ACTIVATING")
            or not request["worker_dispatched"]
            or (historical and not rollback)
            or (rollback and historical != (request["target_sha"] in HISTORICAL_TARGETS))
            or self._worker_is_active(request_id)
        ):
            return request
        active = self.store.load_active()
        if active.active_sha == request["target_sha"]:
            if (
                active.activation_request_id != request_id
                or active.previous_active_sha != request["previous_active_sha"]
            ):
                return request
        else:
            try:
                self._check_uncommitted_resume(request_id, request, active)
            except (DeploymentError, OSError):
                return request
        # A redispatch must not overwrite progress made by the locked worker,
        # including when systemd reports a dispatch error.
        self.dispatch_worker(request_id, rollback=rollback, finalize_only=True)
        return self.store.load_request(request_id)

    def reconcile_activation(self, request_id: str) -> dict[str, Any]:
        with MutationLock(self.config.mutation_lock):
            request = self.store.load_request(request_id)
            if (
                request["state"] != "FAILED"
                or request["operation"] != "activate"
                or request["phase"] != "activation"
                or request["failure"]
                != {
                    "code": "activation-failed",
                    "message": "Canonical ledger database revision disagrees.",
                }
            ):
                raise DeploymentError(
                    "Request is not an externally migrated activation "
                    "finalization failure."
                )
            active = self.store.load_active()
            self.store.verify_active_views(active)
            if active.active_sha != request["previous_active_sha"]:
                raise DeploymentError(
                    "Active production changed after the failed activation."
                )
            self._require_no_newer_request(request)
            contract = RequestContract(
                **{key: request[key] for key in REQUEST_CONTRACT_KEYS}
            )
            candidate = verify_candidate(
                self.config, request["target_sha"], contract, allow_activated=True
            )
            marker = Path(candidate["release_directory"]) / ".activated"
            if marker.is_symlink() or not marker.is_file():
                raise DeploymentError("Candidate activation marker is unsafe.")
            failure_path = self._engine_failure_evidence_path(request_id)
            if failure_path.exists():
                raise DeploymentError(
                    "Successful activation reconciliation has engine failure evidence."
                )
            evidence = self._load_engine_evidence(request, candidate)
            expected_revision = self._validate_engine_database_authority(
                evidence, candidate, active, rollback=False
            )
            live_revision = _live_database_revision(docker=self.config.docker)
            if live_revision != expected_revision:
                raise DeploymentError(
                    "Live database revision is not the candidate repository head."
                )
            prospective = ActiveRecord(
                schema_version=1,
                active_sha=request["target_sha"],
                active_release_directory=candidate["release_directory"],
                manifest_sha256=candidate["manifest_sha256"],
                activation_request_id=request_id,
                activation_workflow={
                    "run_id": request["workflow_run_id"],
                    "run_attempt": request["workflow_run_attempt"],
                },
                activated_at=evidence["completed_at"],
                database_revision=expected_revision,
                previous_active_sha=active.active_sha,
                receipt_reference=None,
                receipt_sha256=None,
            )
            runtime = self._verify_runtime(prospective)
            if any(item.get("restart_count") != 0 for item in runtime.values()):
                raise DeploymentError(
                    "Candidate runtime restarted after successful activation."
                )
            self._verify_current_health()
            receipt_path, receipt_digest = self._write_receipt(
                request, active, candidate, evidence
            )
            prospective = dataclass_replace(
                prospective,
                receipt_reference=str(receipt_path),
                receipt_sha256=receipt_digest,
            )
            self.store.begin_activation_reconciliation(request_id)
            try:
                self.store.finalize_active(request_id, prospective)
            except DeploymentError as error:
                self.store.mark_recoverable(
                    request_id,
                    phase="finalization-retry-required",
                    code="finalization-failed",
                    message=str(error),
                )
                raise
            return self.store.load_request(request_id)

    def _engine_evidence_path(self, request_id: str) -> Path:
        _require_request_id(request_id)
        return self.config.requests_dir / f"{request_id}.engine.json"

    def _engine_failure_evidence_path(self, request_id: str) -> Path:
        _require_request_id(request_id)
        return self.config.requests_dir / f"{request_id}.failure.json"

    def _load_engine_failure_evidence(
        self, request: dict[str, Any], *, expected_exit_code: int
    ) -> dict[str, Any] | None:
        path = self._engine_failure_evidence_path(request["request_id"])
        return self._load_engine_failure_evidence_path(
            path, request, expected_exit_code=expected_exit_code
        )

    def _load_engine_failure_evidence_path(
        self,
        path: Path,
        request: dict[str, Any],
        *,
        expected_exit_code: int,
    ) -> dict[str, Any] | None:
        try:
            if not path.is_file() or path.is_symlink():
                return None
            payload = _load_json(path, label="engine failure evidence")
            if set(payload) != {
                "schema_version",
                "request_id",
                "target_sha",
                "stage",
                "exit_code",
                "observed_at",
            }:
                return None
            if (
                payload["schema_version"] != 1
                or payload["request_id"] != request["request_id"]
                or payload["target_sha"] != request["target_sha"]
                or payload["stage"] not in ACTIVATION_FAILURE_STAGES
                or isinstance(payload["exit_code"], bool)
                or not isinstance(payload["exit_code"], int)
                or payload["exit_code"] != expected_exit_code
                or not 1 <= payload["exit_code"] <= 255
            ):
                return None
            _require_timestamp(
                payload["observed_at"], label="Engine failure observed timestamp"
            )
        except (DeploymentError, OSError, TypeError):
            return None
        return payload

    def _invoke_engine(
        self, request: dict[str, Any], candidate: dict[str, Any]
    ) -> None:
        if self.config.mutation_lock.resolve(strict=False) not in _HELD_LOCKS:
            raise DeploymentError(
                "Controller mutation lock authority is unavailable."
            )
        evidence = self._engine_evidence_path(request["request_id"])
        failure_evidence = self._engine_failure_evidence_path(request["request_id"])
        if failure_evidence.exists():
            raise DeploymentError("The production activation engine failed closed.")
        environment = {
            "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "PRODUCTION_DEPLOY_ENABLED": "true",
            "ACTIVATION_CONFIRMATION": "activate-reviewed-production-release",
            "ACTIVATION_CONTROLLER_LOCK_HELD": "true",
            "RELEASE_DIRECTORY": candidate["release_directory"],
            "RELEASE_MANIFEST": str(
                Path(candidate["release_directory"]) / "release-manifest.env"
            ),
            "RELEASE_MANIFEST_SHA256": candidate["manifest_sha256"],
            "PRODUCTION_BACKUP_DIRECTORY": str(self.config.backup_root),
            "ACTIVATION_EVIDENCE_PATH": str(evidence),
            "ACTIVATION_FAILURE_EVIDENCE_PATH": str(failure_evidence),
            "ACTIVATION_REQUEST_ID": request["request_id"],
            "ACTIVATION_TARGET_SHA": request["target_sha"],
            "INTERNAL_HEALTH_URL": self.config.internal_health_url,
            "EXTERNAL_HEALTH_URL": self.config.external_health_url,
        }
        process = subprocess.run(
            [str(self.config.engine_path)],
            text=True,
            capture_output=True,
            check=False,
            env=environment,
        )
        if process.returncode != 0:
            failure = self._load_engine_failure_evidence(
                request, expected_exit_code=process.returncode
            )
            if failure is not None:
                raise DeploymentError(
                    "The production activation engine failed closed at stage "
                    f"'{failure['stage']}' with exit code {failure['exit_code']}."
                )
            raise DeploymentError("The production activation engine failed closed.")
        if failure_evidence.exists():
            raise DeploymentError("The production activation engine failed closed.")

    def _load_engine_evidence(
        self, request: dict[str, Any], candidate: dict[str, Any]
    ) -> dict[str, Any]:
        evidence_path = self._engine_evidence_path(request["request_id"])
        if evidence_path.is_symlink() or not evidence_path.is_file():
            raise DeploymentError(
                "Activation engine evidence is unavailable or unsafe."
            )
        payload = _load_json(evidence_path, label="engine evidence")
        expected_keys = {
            "schema_version",
            "target_sha",
            "started_at",
            "completed_at",
            "database_revision_before",
            "database_revision_after",
            "postgres_backup_metadata",
            "postgres_backup_checksum",
            "minio_manifest",
            "observation_snapshots",
            "critical_error_count",
            "health_outcome",
            "restart_stability",
        }
        if (
            set(payload) != expected_keys or type(payload["schema_version"]) is not int
            or payload["schema_version"] != 1
        ):
            raise DeploymentError("Engine evidence has an unexpected schema.")
        if payload.get("target_sha") != request["target_sha"]:
            raise DeploymentError("Engine evidence target disagrees.")
        _require_timestamp(payload.get("started_at"), label="Engine start timestamp")
        _require_timestamp(
            payload.get("completed_at"), label="Engine completion timestamp"
        )
        before = _require_revision(payload.get("database_revision_before"))
        after = _require_revision(payload.get("database_revision_after"))
        if before != after:
            raise DeploymentError("Engine database revision changed during activation.")
        if (
            payload.get("health_outcome") != "green"
            or payload.get("restart_stability") != "stable"
            or type(payload["critical_error_count"]) is not int
            or payload["critical_error_count"] != 0
        ):
            raise DeploymentError("Engine health evidence is not green and stable.")
        _require_positive_int(
            payload.get("observation_snapshots"), label="Observation snapshots"
        )
        for key in (
            "postgres_backup_metadata",
            "postgres_backup_checksum",
            "minio_manifest",
        ):
            path = Path(str(payload.get(key)))
            if not path.is_absolute() or not path.is_file():
                raise DeploymentError("Engine backup evidence is unavailable.")
        marker = Path(candidate["release_directory"]) / ".activated"
        if not marker.is_file():
            raise DeploymentError(
                "Activation engine did not publish its completion marker."
            )
        return payload

    @staticmethod
    def _receipt_payload(
        request: dict[str, Any],
        active: ActiveRecord,
        candidate: dict[str, Any],
        evidence: dict[str, Any],
    ) -> dict[str, Any]:
        rollback = request["operation"] == "rollback"
        return {
            "schema_version": 1,
            "kind": "production-rollback" if rollback else "production-activation",
            "request_id": request["request_id"],
            "target_sha": request["target_sha"],
            "previous_active_sha": active.active_sha,
            "source_ci_run_id": request["source_ci_run_id"],
            "source_ci_run_attempt": request["source_ci_run_attempt"],
            "activation_workflow_run_id": request["workflow_run_id"],
            "activation_workflow_run_attempt": request["workflow_run_attempt"],
            "github_environment": "production",
            "candidate_receipt_sha256": candidate["candidate_receipt_sha256"],
            "release_manifest_sha256": candidate["manifest_sha256"],
            "image_digests": candidate["image_digests"],
            "started_at": evidence["started_at"],
            "completed_at": evidence["completed_at"],
            "database_revision_before": evidence["database_revision_before"],
            "database_revision_after": evidence["database_revision_after"],
            "migration_risk_class": 0,
            "postgres_backup_metadata": evidence["postgres_backup_metadata"],
            "postgres_backup_checksum": evidence["postgres_backup_checksum"],
            "minio_manifest": evidence["minio_manifest"],
            "health_outcome": evidence["health_outcome"],
            "observation_snapshots": evidence["observation_snapshots"],
            "critical_error_count": evidence["critical_error_count"],
            "restart_stability": evidence["restart_stability"],
            "resulting_active_sha": request["target_sha"],
            "rollback_from_sha": active.active_sha if rollback else None,
            "rollback_to_sha": request["target_sha"] if rollback else None,
            "outcome": "rolled-back" if rollback else "active",
        }

    def _write_receipt(
        self, request: dict[str, Any], active: ActiveRecord,
        candidate: dict[str, Any], evidence: dict[str, Any],
    ) -> tuple[Path, str]:
        receipt_path = self.config.receipts_dir / f"{request['request_id']}.json"
        receipt = self._receipt_payload(request, active, candidate, evidence)
        if receipt_path.exists():
            if receipt_path.is_symlink() or not receipt_path.is_file():
                raise DeploymentError("Deployment receipt path is unsafe.")
            if _load_json(receipt_path, label="deployment receipt") != receipt:
                raise DeploymentError("Existing deployment receipt conflicts.")
        else:
            atomic_write_json(receipt_path, receipt)
        return receipt_path, sha256_file(receipt_path)

    @staticmethod
    def _prospective_active(
        request: dict[str, Any], active: ActiveRecord,
        candidate: dict[str, Any], evidence: dict[str, Any],
    ) -> ActiveRecord:
        return ActiveRecord(
            schema_version=1,
            active_sha=request["target_sha"],
            active_release_directory=candidate["release_directory"],
            manifest_sha256=candidate["manifest_sha256"],
            activation_request_id=request["request_id"],
            activation_workflow={
                "run_id": request["workflow_run_id"],
                "run_attempt": request["workflow_run_attempt"],
            },
            activated_at=evidence["completed_at"],
            database_revision=evidence["database_revision_after"],
            previous_active_sha=active.active_sha,
            receipt_reference=None,
            receipt_sha256=None,
        )

    def _check_completion(
        self, request: dict[str, Any], active: ActiveRecord,
        candidate: dict[str, Any], evidence: dict[str, Any],
    ) -> ActiveRecord:
        # Check the very same gates before dispatch and again while the
        # recovery worker owns the mutation lock. A stale marker grants nothing.
        rid = request["request_id"]
        failure = self._engine_failure_evidence_path(rid)
        receipt = self.config.receipts_dir / f"{rid}.json"
        rollback = request["operation"] == "rollback"
        engine_phase = "rollback-engine" if rollback else "engine"
        marker = Path(candidate["release_directory"]) / ".activated"
        if (
            request["state"] != ("ROLLING_BACK" if rollback else "ACTIVATING")
            or not request["worker_dispatched"]
            or request["phase"] not in {engine_phase, "finalization-retry-required"}
            or (request["phase"] == engine_phase and request["failure"] is not None)
            or (
                request["phase"] == "finalization-retry-required"
                and (request["failure"] or {}).get("code") != "finalization-failed"
            )
            or request["receipt_reference"] is not None
            or failure.exists() or failure.is_symlink() or receipt.is_symlink()
            or marker.is_symlink()
        ):
            raise DeploymentError("Finalization state is ambiguous.")
        for key in ("postgres_backup_metadata", "postgres_backup_checksum", "minio_manifest"):
            backup = Path(evidence[key])
            if backup.is_symlink() or backup.parent != self.config.backup_root:
                raise DeploymentError("Finalization backup reference is unsafe.")
        if rollback and self._expected_candidate_revision(candidate) != active.database_revision:
            raise DeploymentError("Rollback migration head disagrees.")
        # All three timestamps have already passed timezone-aware validation.
        created = datetime.fromisoformat(request["created_at"].replace("Z", "+00:00"))
        started = datetime.fromisoformat(evidence["started_at"].replace("Z", "+00:00"))
        completed = datetime.fromisoformat(evidence["completed_at"].replace("Z", "+00:00"))
        if not created <= started <= completed:
            raise DeploymentError("Engine chronology disagrees.")
        if receipt.exists():
            expected = self._receipt_payload(request, active, candidate, evidence)
            if not receipt.is_file() or sha256_file(receipt) != hashlib.sha256(
                _canonical_json(expected)
            ).hexdigest():
                raise DeploymentError("Finalization receipt disagrees.")
        target = self._prospective_active(request, active, candidate, evidence)
        if _live_database_revision(docker=self.config.docker) != target.database_revision:
            raise DeploymentError("Finalization database drift.")
        runtime = self._verify_runtime(target)
        if any(item.get("restart_count") != 0 for item in runtime.values()):
            raise DeploymentError("Finalization runtime restarted.")
        self._verify_current_health()
        self._require_no_newer_request(request)
        return target

    def worker(self, request_id: str, *, finalize_only: bool = False) -> dict[str, Any]:
        return self._run_worker(request_id, rollback=False, finalize_only=finalize_only)

    def rollback_worker(self, request_id: str, *, finalize_only: bool = False) -> dict[str, Any]:
        return self._run_worker(request_id, rollback=True, finalize_only=finalize_only)

    def _run_worker(
        self, request_id: str, *, rollback: bool, finalize_only: bool = False
    ) -> dict[str, Any]:
        with MutationLock(self.config.mutation_lock):
            request = self.store.load_request(request_id)
            if request["state"] in TERMINAL_STATES:
                return request
            prepared = request["state"] == "PREPARED"
            if finalize_only and prepared:
                raise DeploymentError("A recovery worker cannot start a new engine.")
            expected_operation = "rollback" if rollback else "activate"
            if request["operation"] != expected_operation:
                raise DeploymentError(
                    "Worker operation disagrees with its fixed entrypoint."
                )
            historical = request_id.startswith("history-")
            if (
                request_id != request["request_id"]
                or (historical and not rollback)
                or (rollback and historical != (request["target_sha"] in HISTORICAL_TARGETS))
            ):
                raise DeploymentError("Worker historical boundary disagrees.")
            active = self.store.load_active()
            if active.active_sha == request["target_sha"]:
                self._verify_runtime(active)
                return self.store.reconcile_committed_finalization(
                    request_id, active, rollback=rollback
                )
            self.store.verify_active_views(active)
            # The ledger may still name the predecessor after a completed
            # cutover. Defer this one runtime check until the worker has
            # proved the sealed transition and complete engine evidence.
            if prepared:
                self._verify_runtime(active)
            if active.active_sha != request["previous_active_sha"]:
                raise DeploymentError(
                    "Active production changed after request preparation."
                )
            if rollback and active.previous_active_sha != request["target_sha"]:
                raise DeploymentError("Rollback target is no longer canonical.")
            contract = RequestContract(
                **{key: request[key] for key in REQUEST_CONTRACT_KEYS}
            )
            candidate = verify_candidate(
                self.config,
                request["target_sha"],
                contract,
                allow_activated=rollback or not prepared,
            )
            if prepared:
                if not request["worker_dispatched"]:
                    self.store.mark_worker_dispatched(request_id)
                request = self.store.transition(
                    request_id,
                    "ROLLING_BACK" if rollback else "ACTIVATING",
                    phase="rollback-engine" if rollback else "engine",
                )
            evidence_path = self._engine_evidence_path(request_id)
            marker = Path(candidate["release_directory"]) / ".activated"
            finalization_started = False
            try:
                failure_path = self._engine_failure_evidence_path(request_id)
                if (
                    failure_path.exists() or failure_path.is_symlink()
                    or evidence_path.is_symlink() or marker.is_symlink()
                    or (prepared and evidence_path.exists())
                    or (not prepared and not evidence_path.is_file())
                    or ((historical or not prepared) and not marker.is_file())
                ):
                    raise DeploymentError("Ambiguous deployment engine state.")
                if historical:
                    self._verify_historical(
                        contract, active, candidate, worker=True, finalizing=not prepared
                    )
                # Only the initial PREPARED -> in-progress transition may cut over.
                if prepared:
                    self._invoke_engine(request, candidate)
                evidence = self._load_engine_evidence(request, candidate)
                self._validate_engine_database_authority(
                    evidence, candidate, active, rollback=rollback
                )
                if prepared:
                    new_active = self._prospective_active(request, active, candidate, evidence)
                else:
                    new_active = self._check_completion(request, active, candidate, evidence)
                finalization_started = True
                receipt_path, receipt_digest = self._write_receipt(
                    request, active, candidate, evidence
                )
                new_active = dataclass_replace(
                    new_active,
                    receipt_reference=str(receipt_path),
                    receipt_sha256=receipt_digest,
                )
                if rollback:
                    self.store.finalize_rollback(request_id, new_active)
                else:
                    self.store.finalize_active(request_id, new_active)
                return self.store.load_request(request_id)
            except OSError as error:
                if not finalization_started:
                    raise
                operation = "Historical" if historical else "Deployment"
                message = f"{operation} finalization storage failure."
                try:
                    self.store.mark_recoverable(
                        request_id, phase="finalization-retry-required",
                        code="finalization-failed", message=message,
                    )
                except (DeploymentError, OSError):
                    # Even this write can fail. Resume can inspect an unmarked,
                    # fully evidenced engine completion after storage recovers.
                    pass
                raise DeploymentError(message) from error
            except DeploymentError as error:
                # A failed second probe must not consume a valid recovery opportunity.
                if finalize_only and not finalization_started:
                    raise
                current = self.store.load_request(request_id)
                if (
                    finalization_started
                    and evidence_path.is_file()
                    and marker.is_file()
                ):
                    self.store.mark_recoverable(
                        request_id,
                        phase="finalization-retry-required",
                        code="finalization-failed",
                        message=str(error),
                    )
                elif current["state"] in {"ACTIVATING", "ROLLING_BACK"}:
                    self.store.transition(
                        request_id,
                        "FAILED",
                        phase="rollback" if rollback else "activation",
                        failure={
                            "code": "rollback-failed"
                            if rollback
                            else "activation-failed",
                            "message": str(error),
                        },
                    )
                raise


def _default_config() -> DeploymentConfig:
    if os.environ.get("PASTEXAM_DEPLOYMENT_TEST_MODE") == "1":
        root = Path(os.environ["PASTEXAM_DEPLOYMENT_TEST_ROOT"]).resolve()
        return DeploymentConfig(
            state_root=root / "state",
            releases_root=root / "releases",
            active_link=root / "pastexam-current",
            active_env=root / "pastexam-current-release.env",
            mutation_lock=root / "activation.lock",
            engine_path=root / "engine",
            backup_root=root / "backups",
            internal_health_url="http://127.0.0.1/api/health",
            external_health_url="https://example.invalid/api/health",
        )
    return DeploymentConfig()


def _print_json(payload: dict[str, Any]) -> None:
    print(json.dumps(payload, sort_keys=True, separators=(",", ":")))


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    subparsers.add_parser("status")
    observe = subparsers.add_parser("observe")
    observe.add_argument("target_sha")
    observe.add_argument("source_ci_run_id", type=int)
    observe.add_argument("source_ci_run_attempt", type=int)
    diagnose = subparsers.add_parser("diagnose-class-zero")
    diagnose.add_argument("target_sha")
    diagnose.add_argument("source_ci_run_id", type=int)
    diagnose.add_argument("source_ci_run_attempt", type=int)
    preflight = subparsers.add_parser("preflight")
    preflight.add_argument("target_sha")
    preflight.add_argument("source_ci_run_id", type=int)
    preflight.add_argument("source_ci_run_attempt", type=int)
    start = subparsers.add_parser("start")
    start.add_argument("target_sha")
    start.add_argument("request_id")
    start.add_argument("source_ci_run_id", type=int)
    start.add_argument("source_ci_run_attempt", type=int)
    start.add_argument("workflow_run_id", type=int)
    start.add_argument("workflow_run_attempt", type=int)
    request_status = subparsers.add_parser("request-status")
    request_status.add_argument("request_id")
    receipt = subparsers.add_parser("receipt")
    receipt.add_argument("request_id")
    resume = subparsers.add_parser("resume")
    resume.add_argument("request_id")
    reconcile = subparsers.add_parser("reconcile-activation")
    reconcile.add_argument("request_id")
    rollback_preflight = subparsers.add_parser("rollback-preflight")
    rollback_preflight.add_argument("target_sha")
    rollback_preflight.add_argument("source_ci_run_id", type=int)
    rollback_preflight.add_argument("source_ci_run_attempt", type=int)
    for name in ("rollback-start", "historical-check", "historical-start"):
        rollback_start = subparsers.add_parser(name)
        rollback_start.add_argument("target_sha")
        rollback_start.add_argument("request_id")
        rollback_start.add_argument("source_ci_run_id", type=int)
        rollback_start.add_argument("source_ci_run_attempt", type=int)
        rollback_start.add_argument("workflow_run_id", type=int)
        rollback_start.add_argument("workflow_run_attempt", type=int)
    worker = subparsers.add_parser("worker")
    worker.add_argument("request_id")
    worker.add_argument("--finalize-only", action="store_true")
    rollback_worker = subparsers.add_parser("rollback-worker")
    rollback_worker.add_argument("request_id")
    rollback_worker.add_argument("--finalize-only", action="store_true")
    seed = subparsers.add_parser("seed-active")
    seed.add_argument("active_sha")
    seed.add_argument("manifest_sha256")
    seed.add_argument("activated_at")
    seed.add_argument("database_revision")
    return parser


def _request_from_args(
    args: argparse.Namespace, *, operation: str = "activate"
) -> RequestContract:
    return RequestContract(
        schema_version=1,
        request_id=getattr(args, "request_id", "preflight-only"),
        operation=operation,
        target_sha=args.target_sha,
        source_ci_run_id=args.source_ci_run_id,
        source_ci_run_attempt=args.source_ci_run_attempt,
        workflow_run_id=getattr(args, "workflow_run_id", 1),
        workflow_run_attempt=getattr(args, "workflow_run_attempt", 1),
    ).validate()


def main() -> int:
    args = _parser().parse_args()
    config = _default_config()
    store = DeploymentStore(config)
    controller = DeploymentController(config)
    try:
        if args.command == "status":
            _print_json(controller.status())
        elif args.command == "observe":
            evidence = controller.observe(args.target_sha, _request_from_args(args))
            _print_json(evidence)
            if evidence["db_current_revision"] is None:
                return 2
        elif args.command == "diagnose-class-zero":
            _print_json(
                controller.diagnose_class_zero(
                    args.target_sha, _request_from_args(args)
                )
            )
        elif args.command == "preflight":
            request = _request_from_args(args)
            active = store.load_active()
            candidate = controller.preflight(request.target_sha, request)
            _print_json(
                {
                    "schema_version": 1,
                    "outcome": "eligible",
                    "target_sha": request.target_sha,
                    "current_active_sha": active.active_sha,
                    "manifest_sha256": candidate["manifest_sha256"],
                    "candidate_receipt_sha256": candidate["candidate_receipt_sha256"],
                }
            )
        elif args.command == "start":
            _print_json(controller.start(_request_from_args(args)))
        elif args.command == "rollback-preflight":
            request = _request_from_args(args, operation="rollback")
            active = store.load_active()
            if active.previous_active_sha != request.target_sha:
                raise DeploymentError("Rollback target is not canonical.")
            candidate = controller.preflight(request.target_sha, request)
            _print_json(
                {
                    "schema_version": 1,
                    "outcome": "rollback-eligible",
                    "target_sha": request.target_sha,
                    "current_active_sha": active.active_sha,
                    "database_revision": active.database_revision,
                    "manifest_sha256": candidate["manifest_sha256"],
                    "candidate_receipt_sha256": candidate["candidate_receipt_sha256"],
                }
            )
        elif args.command == "historical-check":
            _print_json(controller.historical_check(_request_from_args(args, operation="rollback")))
        elif args.command == "historical-start":
            _print_json(controller.historical_start(_request_from_args(args, operation="rollback")))
        elif args.command == "rollback-start":
            _print_json(
                controller.rollback_start(
                    _request_from_args(args, operation="rollback")
                )
            )
        elif args.command == "request-status":
            _print_json(store.load_request(args.request_id))
        elif args.command == "receipt":
            request = store.load_request(args.request_id)
            if (
                request["state"] not in TERMINAL_STATES
                or request["receipt_reference"] is None
            ):
                raise DeploymentError("Deployment receipt is not available.")
            receipt_path = Path(request["receipt_reference"])
            if sha256_file(receipt_path) != request["receipt_sha256"]:
                raise DeploymentError("Deployment receipt checksum disagrees.")
            _print_json(_load_json(receipt_path, label="deployment receipt"))
        elif args.command == "resume":
            _print_json(controller.resume(args.request_id))
        elif args.command == "reconcile-activation":
            _print_json(controller.reconcile_activation(args.request_id))
        elif args.command in {"worker", "rollback-worker"}:
            worker = controller.worker if args.command == "worker" else controller.rollback_worker
            _print_json(worker(args.request_id, finalize_only=args.finalize_only))
        else:
            active = ActiveRecord(
                schema_version=1,
                active_sha=_require_sha(args.active_sha, label="Active SHA"),
                active_release_directory=str(config.releases_root / args.active_sha),
                manifest_sha256=_require_digest(
                    args.manifest_sha256, label="Manifest checksum"
                ),
                activation_request_id=None,
                activation_workflow=None,
                activated_at=_require_timestamp(
                    args.activated_at, label="Activation timestamp"
                ),
                database_revision=_require_revision(args.database_revision),
                previous_active_sha=None,
                receipt_reference=None,
                receipt_sha256=None,
            )
            with MutationLock(config.mutation_lock):
                store.seed_active(active)
            _print_json(
                {
                    "schema_version": 1,
                    "outcome": "seeded",
                    "active_sha": active.active_sha,
                }
            )
    except PreflightFailure as error:
        if error.evidence is not None:
            _print_json(error.evidence)
        print(f"Production deployment control failed: {error}", file=sys.stderr)
        return 2
    except DeploymentError as error:
        print(f"Production deployment control failed: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
