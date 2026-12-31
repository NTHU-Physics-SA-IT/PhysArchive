from __future__ import annotations

import errno
import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import time
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
CONTROL_PATH = REPOSITORY_ROOT / "scripts" / "production-deployment-control.py"


def _load_control():
    spec = importlib.util.spec_from_file_location(
        "production_deployment_control", CONTROL_PATH
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture()
def control():
    return _load_control()


@pytest.fixture()
def config(control, tmp_path: Path):
    releases = tmp_path / "releases"
    releases.mkdir()
    state = tmp_path / "state"
    active_env = tmp_path / "pastexam-current-release.env"
    active_env.write_text(
        "release_sha=old\n"
        "release_dir=/opt/pastexam-releases/old\n"
        "activated_at=2026-01-01T00:00:00Z\n"
        "production_override=/etc/pastexam/docker-compose.edge.yml\n"
        "postgres_volume=pastexam-postgres-data\n"
        "minio_volume=pastexam-minio-data\n"
        "redis_volume=pastexam-redis-data\n",
        encoding="utf-8",
    )
    return control.DeploymentConfig(
        state_root=state,
        releases_root=releases,
        active_link=tmp_path / "pastexam-current",
        active_env=active_env,
        mutation_lock=tmp_path / "activation.lock",
        engine_path=tmp_path / "engine",
        activation_contract_path=tmp_path / "activation-contract",
        systemd_run="systemd-run",
        systemctl="systemctl",
        internal_health_url="http://127.0.0.1/api/health",
        external_health_url="https://example.invalid/api/health",
        runtime_verification=False,
    )


def _active(control, config, sha: str = "a" * 40):
    release = config.releases_root / sha
    release.mkdir()
    manifest = release / "release-manifest.env"
    manifest.write_text(f"release_sha={sha}\n", encoding="utf-8")
    manifest_digest = control.sha256_file(manifest)
    (release / ".activated").write_text(f"{manifest_digest}\n", encoding="utf-8")
    return control.ActiveRecord(
        schema_version=1,
        active_sha=sha,
        active_release_directory=str(release),
        manifest_sha256=manifest_digest,
        activation_request_id=None,
        activation_workflow=None,
        activated_at="2026-09-01T00:00:00Z",
        database_revision="9f1c2a7e4b63",
        previous_active_sha=None,
        receipt_reference=None,
        receipt_sha256=None,
    )


def _request(control, target: str = "b" * 40, request_id: str = "activation-100-1"):
    return control.RequestContract(
        schema_version=1,
        request_id=request_id,
        operation="activate",
        target_sha=target,
        source_ci_run_id=99,
        source_ci_run_attempt=1,
        workflow_run_id=100,
        workflow_run_attempt=1,
    )


def _candidate(
    control, config, request, *, legacy_nginx: bool = False, preparation: int = 88
) -> Path:
    release = config.releases_root / request.target_sha
    release.mkdir()
    frontend_digest = "sha256:" + "1" * 64
    backend_digest = "sha256:" + "2" * 64
    nginx_digest = control.NGINX_DIGEST
    files = {
        ".release-source-sha": f"{request.target_sha}\n",
        "docker/docker-compose.prod.yml": (
            "services:\n  nginx:\n    image: nginx:1.29.2\n"
            if legacy_nginx
            else "services: {}\n"
        ),
        "backend/alembic/versions/111111111111_root.py": (
            'revision: str = "111111111111"\n'
            "down_revision = None\n"
        ),
        "backend/alembic/versions/9f1c2a7e4b63_current.py": (
            'revision = "9f1c2a7e4b63"\n'
            'down_revision = "111111111111"\n'
        ),
        "backend/alembic/versions/c3f8a1d6e9b2_head.py": (
            'revision = "c3f8a1d6e9b2"\n'
            'down_revision: str = "9f1c2a7e4b63"\n'
        ),
    }
    for relative, content in files.items():
        path = release / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    files_lines = "".join(
        f"{control.sha256_file(release / relative)}  {relative}\n" for relative in files
    )
    files_path = release / ".release-files.sha256"
    files_path.write_text(files_lines, encoding="utf-8")
    manifest = release / "release-manifest.env"
    manifest_source = (
        f"release_sha={request.target_sha}\n"
        f"workflow_run_id={preparation}\nworkflow_run_attempt=1\n"
        f"source_ci_run_id={request.source_ci_run_id}\n"
        f"source_ci_run_attempt={request.source_ci_run_attempt}\n"
        f"frontend_image=ghcr.io/example/app:frontend-{request.target_sha}@{frontend_digest}\n"
        f"frontend_image_digest={frontend_digest}\n"
        f"backend_image=ghcr.io/example/app:backend-{request.target_sha}@{backend_digest}\n"
        f"backend_image_digest={backend_digest}\n"
    )
    if not legacy_nginx:
        manifest_source += (
            f"nginx_image=nginx:1.29.2@{nginx_digest}\n"
            f"nginx_image_digest={nginx_digest}\n"
        )
    if preparation != 88:
        manifest_source += (
            f"source_archive_sha256={'3' * 64}\n"
            f"release_files_sha256={control.sha256_file(files_path)}\n"
        )
    manifest.write_text(manifest_source, encoding="utf-8")
    receipt = {
        "schema_version": 1,
        "kind": "production-candidate-preparation",
        "source_sha": request.target_sha,
        "workflow_run_id": preparation,
        "workflow_run_attempt": 1,
        "source_ci_run_id": request.source_ci_run_id,
        "source_ci_run_attempt": request.source_ci_run_attempt,
        "prepared_at": "2026-09-01T00:00:00Z",
        "image_digests": {
            "frontend": frontend_digest,
            "backend": backend_digest,
            **({} if legacy_nginx else {"nginx": nginx_digest}),
        },
        "package_sha256": "3" * 64,
        "release_files_sha256": control.sha256_file(files_path),
        "release_manifest_sha256": control.sha256_file(manifest),
        "release_id": request.target_sha,
        "release_path": f"releases/{request.target_sha}",
        "outcome": "verified",
    }
    receipt_path = release / "candidate-receipt.json"
    receipt_path.write_text(
        json.dumps(receipt, sort_keys=True, separators=(",", ":")) + "\n",
        encoding="utf-8",
    )
    (release / "candidate-receipt.sha256").write_text(
        f"{control.sha256_file(receipt_path)}  candidate-receipt.json\n",
        encoding="utf-8",
    )
    return release


def _fake_engine_success(
    control, controller, request, candidate, *, database_revision="c3f8a1d6e9b2",
    started_at="2026-09-01T01:00:00Z", completed_at="2026-09-01T01:15:00Z",
) -> None:
    backup_root = controller.config.backup_root
    backup_root.mkdir(parents=True, exist_ok=True)
    postgres_metadata = backup_root / "postgres.metadata.json"
    postgres_checksum = backup_root / "postgres.sha256"
    minio_manifest = backup_root / "minio.jsonl"
    for path in (postgres_metadata, postgres_checksum, minio_manifest):
        path.write_text("verified\n", encoding="utf-8")
    evidence = {
        "schema_version": 1,
        "target_sha": request["target_sha"],
        "started_at": started_at,
        "completed_at": completed_at,
        "database_revision_before": database_revision,
        "database_revision_after": database_revision,
        "postgres_backup_metadata": str(postgres_metadata),
        "postgres_backup_checksum": str(postgres_checksum),
        "minio_manifest": str(minio_manifest),
        "observation_snapshots": 3,
        "critical_error_count": 0,
        "health_outcome": "green",
        "restart_stability": "stable",
    }
    control.atomic_write_json(
        controller._engine_evidence_path(request["request_id"]), evidence
    )
    (Path(candidate["release_directory"]) / ".activated").write_text(
        f"{candidate['manifest_sha256']}\n", encoding="utf-8"
    )


def _failed_external_migration_finalization(control, config):
    config = replace(config, backup_root=config.state_root.parent / "backups")
    store = control.DeploymentStore(config)
    active = _active(control, config)
    store.seed_active(active)
    request = _request(control)
    _candidate(control, config, request)
    store.prepare_request(request, previous_active_sha=active.active_sha)
    store.transition(request.request_id, "ACTIVATING", phase="engine")
    controller = control.DeploymentController(config)
    candidate = control.verify_candidate(
        config, request.target_sha, request, allow_activated=False
    )
    _fake_engine_success(
        control,
        controller,
        control.asdict(request),
        candidate,
        database_revision="c3f8a1d6e9b2",
    )
    store.transition(
        request.request_id,
        "FAILED",
        phase="activation",
        failure={
            "code": "activation-failed",
            "message": "Canonical ledger database revision disagrees.",
        },
    )
    return config, store, active, request, controller


def test_atomic_active_ledger_write_has_no_partial_residue(control, config) -> None:
    store = control.DeploymentStore(config)
    active = _active(control, config)

    store.seed_active(active)

    assert store.load_active() == active
    assert not list(config.state_root.glob("*.partial-*"))
    assert config.active_link.resolve() == Path(active.active_release_directory)
    values = control.read_env_file(config.active_env)
    assert values["release_sha"] == active.active_sha
    assert values["release_dir"] == active.active_release_directory
    assert values["production_override"] == "/etc/pastexam/docker-compose.edge.yml"


def test_corrupt_canonical_ledger_fails_closed_and_temp_file_is_ignored(
    control, config
) -> None:
    store = control.DeploymentStore(config)
    store.initialize()
    config.active_ledger.write_text("{not-json", encoding="utf-8")
    config.active_ledger.with_name("active.json.partial-crash").write_text(
        json.dumps({"active_sha": "a" * 40}), encoding="utf-8"
    )

    with pytest.raises(control.DeploymentError, match="active ledger"):
        store.load_active()


def _runtime_inspect(active, images: dict[str, str]) -> list[dict]:
    return [
        {
            "Name": f"/{name}",
            "Id": name,
            "Config": {
                "Image": image,
                "Labels": {
                    "com.docker.compose.project.working_dir": active.active_release_directory
                },
            },
            "State": {"Status": "running", "Health": {"Status": "healthy"}},
            "RestartCount": 0,
        }
        for name, image in images.items()
    ]


def _runtime_manifest(active, images: dict[str, str]) -> None:
    manifest = Path(active.active_release_directory) / "release-manifest.env"
    manifest.write_text(
        f"release_sha={active.active_sha}\n"
        f"backend_image={images['pastexam-backend']}\n"
        f"frontend_image={images['pastexam-frontend']}\n"
        f"nginx_image={images['pastexam-nginx']}\n",
        encoding="utf-8",
    )


def test_runtime_verification_binds_images_working_directory_and_health(
    control, config, monkeypatch
) -> None:
    active = _active(control, config)
    images = {
        "pastexam-backend": "ghcr.io/example/backend:release@sha256:" + "1" * 64,
        "pastexam-frontend": "ghcr.io/example/frontend:release@sha256:" + "2" * 64,
        "pastexam-nginx": "nginx:1.29.2@sha256:" + "3" * 64,
    }
    _runtime_manifest(active, images)
    inspected = _runtime_inspect(active, images)
    monkeypatch.setattr(
        control.subprocess,
        "run",
        lambda *args, **kwargs: control.subprocess.CompletedProcess(
            args[0], 0, stdout=json.dumps(inspected), stderr=""
        ),
    )

    evidence = control.verify_runtime(active)

    assert set(evidence) == set(images)
    assert all(item["health"] == "healthy" for item in evidence.values())


def test_runtime_verification_rejects_image_drift(control, config, monkeypatch) -> None:
    active = _active(control, config)
    images = {
        "pastexam-backend": "ghcr.io/example/backend:release@sha256:" + "1" * 64,
        "pastexam-frontend": "ghcr.io/example/frontend:release@sha256:" + "2" * 64,
        "pastexam-nginx": "nginx:1.29.2@sha256:" + "3" * 64,
    }
    _runtime_manifest(active, images)
    inspected = _runtime_inspect(active, images)
    inspected[0]["Config"]["Image"] = (
        "ghcr.io/example/backend:release@sha256:" + "f" * 64
    )
    monkeypatch.setattr(
        control.subprocess,
        "run",
        lambda *args, **kwargs: control.subprocess.CompletedProcess(
            args[0], 0, stdout=json.dumps(inspected), stderr=""
        ),
    )

    with pytest.raises(control.DeploymentError, match="canonical ledger"):
        control.verify_runtime(active)


def test_duplicate_identical_request_is_idempotent(control, config) -> None:
    store = control.DeploymentStore(config)
    request = _request(control)

    first, created = store.prepare_request(request, previous_active_sha="a" * 40)
    second, duplicate_created = store.prepare_request(
        request, previous_active_sha="a" * 40
    )

    assert created is True
    assert duplicate_created is False
    assert first == second
    assert second["state"] == "PREPARED"


def test_conflicting_duplicate_request_is_rejected(control, config) -> None:
    store = control.DeploymentStore(config)
    request = _request(control)
    store.prepare_request(request, previous_active_sha="a" * 40)

    with pytest.raises(control.DeploymentError, match="immutable input"):
        store.prepare_request(
            replace(request, target_sha="c" * 40), previous_active_sha="a" * 40
        )


def test_illegal_state_transition_is_rejected(control, config) -> None:
    store = control.DeploymentStore(config)
    request = _request(control)
    store.prepare_request(request, previous_active_sha="a" * 40)

    with pytest.raises(control.DeploymentError, match="transition"):
        store.transition(request.request_id, "ACTIVE", phase="finalized")

    activating = store.transition(request.request_id, "ACTIVATING", phase="preflight")
    failed = store.transition(
        request.request_id,
        "FAILED",
        phase="preflight",
        failure={"code": "candidate-invalid", "message": "candidate rejected"},
    )
    assert activating["state"] == "ACTIVATING"
    assert failed["state"] == "FAILED"


def test_only_one_mutation_lock_holder_is_allowed(control, config) -> None:
    first = control.MutationLock(config.mutation_lock)
    second = control.MutationLock(config.mutation_lock)

    with first, pytest.raises(control.DeploymentError, match="mutation is active"):
        second.acquire()


def test_invoke_engine_requires_worker_lock_and_sets_narrow_internal_authority(
    control, config, monkeypatch
) -> None:
    controller = control.DeploymentController(config)
    request = control.asdict(_request(control))
    candidate = {
        "release_directory": str(config.releases_root / request["target_sha"]),
        "manifest_sha256": "f" * 64,
    }
    calls: list[dict[str, object]] = []

    def successful_engine(command, **kwargs):
        calls.append(kwargs)
        return control.subprocess.CompletedProcess(command, 0, stdout="", stderr="")

    monkeypatch.setattr(control.subprocess, "run", successful_engine)

    with pytest.raises(control.DeploymentError, match="mutation lock authority"):
        controller._invoke_engine(request, candidate)
    assert calls == []

    with control.MutationLock(config.mutation_lock):
        controller._invoke_engine(request, candidate)

    assert len(calls) == 1
    environment = calls[0]["env"]
    assert environment["ACTIVATION_CONTROLLER_LOCK_HELD"] == "true"
    assert environment["ACTIVATION_REQUEST_ID"] == request["request_id"]
    assert environment["ACTIVATION_TARGET_SHA"] == request["target_sha"]


def test_preflight_engine_does_not_receive_controller_lock_authority(
    control, config, monkeypatch
) -> None:
    store = control.DeploymentStore(config)
    active = _active(control, config)
    store.seed_active(active)
    request = _request(control)
    _candidate(control, config, request)
    calls: list[dict[str, object]] = []

    def successful_engine(command, **kwargs):
        calls.append(kwargs)
        return control.subprocess.CompletedProcess(command, 0, stdout="", stderr="")

    monkeypatch.setattr(control.subprocess, "run", successful_engine)

    control.DeploymentController(config).preflight(request.target_sha, request)

    assert len(calls) == 1
    assert "ACTIVATION_CONTROLLER_LOCK_HELD" not in calls[0]["env"]


def _live_revision_process(control, command, **kwargs):
    if command[1:3] == ["inspect", "--format"]:
        return control.subprocess.CompletedProcess(
            command, 0, stdout="/pastexam-postgres|pastexam|db|running|healthy\n", stderr=""
        )
    assert command == [
        "docker",
        "exec",
        "-i",
        "pastexam-postgres",
        "sh",
        "-lc",
        (
            'exec psql -X --no-psqlrc -q -A -t -v ON_ERROR_STOP=1 '
            '-U "$POSTGRES_USER" -d "$POSTGRES_DB"'
        ),
    ]
    assert kwargs["input"] == control.LIVE_REVISION_SQL
    return control.subprocess.CompletedProcess(
        command,
        0,
        stdout=(
            "BEGIN\n"
            f'{control.LIVE_REVISION_MARKER}'
            '{"read_only":true,"ledger_row_count":1,'
            '"current_revision":"9f1c2a7e4b63"}\n'
            "ROLLBACK\n"
        ),
        stderr="secret raw database error must not escape",
    )


def _probe_live_revision(
    control,
    monkeypatch,
    *,
    stdout: str = "",
    process_returncode: int = 0,
    timeout_on_call: int | None = None,
):
    calls: list[list[str]] = []

    def run(command, **kwargs):
        calls.append(command)
        if timeout_on_call == len(calls):
            raise control.subprocess.TimeoutExpired(command, kwargs.get("timeout", 1))
        if command[1:3] == ["inspect", "--format"]:
            return control.subprocess.CompletedProcess(
                command,
                0,
                stdout="/pastexam-postgres|pastexam|db|running|healthy\n",
                stderr="",
            )
        return control.subprocess.CompletedProcess(
            command,
            process_returncode,
            stdout=stdout,
            stderr="secret raw database error must not escape",
        )

    monkeypatch.setattr(control.subprocess, "run", run)
    return control._live_database_revision(docker="docker"), calls


def test_live_revision_psql_output_is_deterministic(
    control, monkeypatch
) -> None:
    revision = "a5f7c9d2e4b6"
    stdout = (
        f'{control.LIVE_REVISION_MARKER}'
        '{"read_only":true,"ledger_row_count":1,'
        f'"current_revision":"{revision}"}}\n'
    )

    result, calls = _probe_live_revision(control, monkeypatch, stdout=stdout)

    assert result == revision
    assert calls[1] == [
        "docker",
        "exec",
        "-i",
        "pastexam-postgres",
        "sh",
        "-lc",
        (
            'exec psql -X --no-psqlrc -q -A -t -v ON_ERROR_STOP=1 '
            '-U "$POSTGRES_USER" -d "$POSTGRES_DB"'
        ),
    ]


def test_live_revision_strict_parser_rejects_aligned_psql_output(
    control, monkeypatch
) -> None:
    stdout = (
        "BEGIN\n"
        "                            ?column?\n"
        "----------------------------------------------------------------\n"
        f' {control.LIVE_REVISION_MARKER}'
        '{"read_only":true,"ledger_row_count":1,'
        '"current_revision":"a5f7c9d2e4b6"}\n'
        "(1 row)\n\n"
        "ROLLBACK\n"
    )

    result, _ = _probe_live_revision(control, monkeypatch, stdout=stdout)

    assert result is None


def test_live_revision_parser_rejects_malformed_or_ambiguous_output(
    control, monkeypatch
) -> None:
    marker = control.LIVE_REVISION_MARKER
    valid = {
        "read_only": True,
        "ledger_row_count": 1,
        "current_revision": "a5f7c9d2e4b6",
    }
    cases = (
        "no marker\n",
        (marker + json.dumps(valid) + "\n") * 2,
        marker + "{malformed}\n",
        marker
        + '{"read_only":true,"read_only":true,"ledger_row_count":1,'
        + '"current_revision":"a5f7c9d2e4b6"}\n',
        marker + json.dumps({**valid, "unexpected": True}) + "\n",
        marker + json.dumps({**valid, "read_only": False}) + "\n",
        marker + json.dumps({**valid, "ledger_row_count": 0}) + "\n",
        marker + json.dumps({**valid, "ledger_row_count": 2}) + "\n",
        marker + json.dumps({**valid, "current_revision": None}) + "\n",
        marker + json.dumps({**valid, "current_revision": "BAD"}) + "\n",
    )

    for stdout in cases:
        result, _ = _probe_live_revision(control, monkeypatch, stdout=stdout)
        assert result is None


def test_live_revision_process_failures_and_output_limit_fail_closed(
    control, monkeypatch
) -> None:
    result, _ = _probe_live_revision(
        control,
        monkeypatch,
        stdout="x" * (control.LIVE_REVISION_MAX_OUTPUT_BYTES + 1),
    )
    assert result is None

    result, _ = _probe_live_revision(
        control, monkeypatch, process_returncode=1
    )
    assert result is None

    result, _ = _probe_live_revision(control, monkeypatch, timeout_on_call=1)
    assert result is None

    result, _ = _probe_live_revision(control, monkeypatch, timeout_on_call=2)
    assert result is None


def test_observe_returns_fixed_live_source_bound_read_only_evidence(
    control, config, monkeypatch
) -> None:
    store = control.DeploymentStore(config)
    active = replace(_active(control, config), database_revision="111111111111")
    store.seed_active(active)
    request = _request(control)
    _candidate(control, config, request)
    calls: list[list[str]] = []

    def run(command, **kwargs):
        calls.append(command)
        return _live_revision_process(control, command, **kwargs)

    monkeypatch.setattr(control.subprocess, "run", run)

    evidence = control.DeploymentController(config).observe(request.target_sha, request)

    assert evidence == {
        "schema_version": 1,
        "current_active_sha": active.active_sha,
        "db_current_revision": "9f1c2a7e4b63",
        "expected_revision": "c3f8a1d6e9b2",
        "migration_delta": 1,
        "schema_match": False,
        "failed_stage": None,
    }
    assert evidence["db_current_revision"] != active.database_revision
    assert len(calls) == 2
    flattened = " ".join(" ".join(command) for command in calls)
    for forbidden in (
        "compose run",
        "docker run",
        "compose up",
        "compose down",
        "compose pull",
        "restart",
        " start",
        " stop",
        "recreate",
        "upgrade",
        "backup",
        "systemctl",
    ):
        assert forbidden not in flattened
    normalized_sql = control.LIVE_REVISION_SQL.lower()
    assert "begin transaction read only" in normalized_sql
    assert "from alembic_version" in normalized_sql
    assert "rollback" in normalized_sql
    for forbidden_sql in (
        "insert ",
        "update ",
        "delete ",
        "merge ",
        "truncate ",
        "alter ",
        "create ",
        "drop ",
        "grant ",
        "revoke ",
        "copy ",
        "vacuum ",
        "reindex ",
        "call ",
        "do ",
        "advisory_lock",
    ):
        assert forbidden_sql not in normalized_sql


def test_class_zero_diagnostic_binds_authority_without_deployment_state(
    control, config, monkeypatch
) -> None:
    store = control.DeploymentStore(config)
    active = _active(control, config)
    store.seed_active(active)
    request = _request(control)
    _candidate(control, config, request)
    calls: list[tuple[list[str], dict]] = []
    payload = {
        "schema_version": 1,
        "kind": "production-class-zero-diagnostic",
        "target_sha": request.target_sha,
        "source_ci_run_id": request.source_ci_run_id,
        "source_ci_run_attempt": request.source_ci_run_attempt,
        "current_active_sha": active.active_sha,
        "report_produced": True,
        "report_json_valid": True,
        "probe_outcome": "ineligible",
        "database_connected": True,
        "repository_head_count": 1,
        "multiple_heads": False,
        "ledger_revision_count": 1,
        "current_revision": "c3f8a1d6e9b2",
        "expected_revision": "c3f8a1d6e9b2",
        "current_revision_known": True,
        "current_equals_head": True,
        "structural_schema_matches_head": False,
        "upgrade_allowed": False,
        "class_zero_eligible": False,
        "failed_schema_checks": ["archives.indexes"],
        "migration_error_categories": ["schema"],
        "migration_error_count": 1,
        "failure_codes": [
            "structural_schema_mismatch",
            "report_errors_present",
            "upgrade_disallowed",
        ],
    }

    def run(command, **kwargs):
        calls.append((command, kwargs))
        if command == [str(config.engine_path)]:
            return control.subprocess.CompletedProcess(
                command,
                0,
                stdout=json.dumps(payload),
                stderr="raw secret must not escape",
            )
        assert command[:3] == [
            "python3",
            str(config.activation_contract_path),
            "validate-class-zero-diagnostic",
        ]
        input_path = Path(command[command.index("--input") + 1])
        output_path = Path(command[command.index("--output") + 1])
        output_path.write_text(input_path.read_text(encoding="utf-8"), encoding="utf-8")
        return control.subprocess.CompletedProcess(command, 0, stdout="", stderr="")

    monkeypatch.setattr(control.subprocess, "run", run)
    before = sorted(config.state_root.rglob("*"))

    result = control.DeploymentController(config).diagnose_class_zero(
        request.target_sha, request
    )

    after = sorted(config.state_root.rglob("*"))
    assert result == payload
    assert before == after
    assert len(calls) == 2
    engine_environment = calls[0][1]["env"]
    assert engine_environment["ACTIVATION_CLASS_ZERO_DIAGNOSTIC_ONLY"] == "true"
    assert engine_environment["ACTIVATION_TARGET_SHA"] == request.target_sha
    assert engine_environment["ACTIVATION_SOURCE_CI_RUN_ID"] == "99"
    assert engine_environment["ACTIVATION_SOURCE_CI_RUN_ATTEMPT"] == "1"
    assert engine_environment["ACTIVATION_CURRENT_ACTIVE_SHA"] == active.active_sha
    assert engine_environment["ACTIVATION_EXPECTED_REVISION"] == "c3f8a1d6e9b2"
    assert "ACTIVATION_PREFLIGHT_ONLY" not in engine_environment
    assert "ACTIVATION_EVIDENCE_PATH" not in engine_environment
    assert "ACTIVATION_FAILURE_EVIDENCE_PATH" not in engine_environment


def test_class_zero_diagnostic_never_returns_raw_engine_failure(
    control, config, monkeypatch
) -> None:
    store = control.DeploymentStore(config)
    active = _active(control, config)
    store.seed_active(active)
    request = _request(control)
    _candidate(control, config, request)
    monkeypatch.setattr(
        control.subprocess,
        "run",
        lambda command, **kwargs: control.subprocess.CompletedProcess(
            command,
            2,
            stdout="raw stdout /private/path SELECT secret",
            stderr="raw stderr password",
        ),
    )

    with pytest.raises(
        control.DeploymentError,
        match=r"^The Class-0 diagnostic probe failed closed\.$",
    ) as failure:
        control.DeploymentController(config).diagnose_class_zero(
            request.target_sha, request
        )

    rendered = str(failure.value)
    assert "private" not in rendered
    assert "SELECT" not in rendered
    assert "password" not in rendered


def test_observe_never_substitutes_ledger_revision_when_live_query_fails(
    control, config, monkeypatch
) -> None:
    store = control.DeploymentStore(config)
    active = _active(control, config)
    store.seed_active(active)
    request = _request(control)
    _candidate(control, config, request)
    monkeypatch.setattr(
        control.subprocess,
        "run",
        lambda command, **kwargs: control.subprocess.CompletedProcess(
            command, 1, stdout="", stderr="raw secret"
        ),
    )

    evidence = control.DeploymentController(config).observe(request.target_sha, request)

    assert evidence["db_current_revision"] is None
    assert evidence["migration_delta"] is None
    assert evidence["schema_match"] is None
    assert active.database_revision == "9f1c2a7e4b63"


def test_migration_delta_is_zero_only_at_exact_head_and_ambiguous_is_null(
    control,
) -> None:
    graph = {
        "111111111111": (),
        "aaaaaaaaaaaa": ("111111111111",),
        "bbbbbbbbbbbb": ("111111111111",),
        "cccccccccccc": ("aaaaaaaaaaaa", "bbbbbbbbbbbb"),
    }

    assert control._migration_delta("cccccccccccc", "cccccccccccc", graph) == 0
    assert control._migration_delta("111111111111", "cccccccccccc", graph) is None
    assert control._migration_delta("dddddddddddd", "cccccccccccc", graph) is None


def test_candidate_multiple_head_migration_graph_fails_closed(
    control, config
) -> None:
    request = _request(control)
    release = _candidate(control, config, request)
    relative = "backend/alembic/versions/dddddddddddd_other_head.py"
    migration = release / relative
    migration.write_text(
        'revision = "dddddddddddd"\ndown_revision = "111111111111"\n',
        encoding="utf-8",
    )
    with (release / ".release-files.sha256").open("a", encoding="utf-8") as manifest:
        manifest.write(f"{control.sha256_file(migration)}  {relative}\n")

    with pytest.raises(control.DeploymentError, match="one head"):
        control._candidate_migration_graph(release)


def test_current_repository_migration_graph_resolves_exact_single_head(
    control, tmp_path: Path
) -> None:
    release = tmp_path / ("b" * 40)
    target = release / "backend" / "alembic" / "versions"
    target.mkdir(parents=True)
    lines: list[str] = []
    source = REPOSITORY_ROOT / "backend" / "alembic" / "versions"
    for migration in sorted(source.glob("*.py")):
        copied = target / migration.name
        copied.write_bytes(migration.read_bytes())
        relative = copied.relative_to(release).as_posix()
        lines.append(f"{control.sha256_file(copied)}  {relative}\n")
    (release / ".release-files.sha256").write_text("".join(lines), encoding="utf-8")

    head, graph = control._candidate_migration_graph(release)

    assert head == "c3f8a1d6e9b2"
    assert graph[head] == ("a5f7c9d2e4b6",)
    assert control._migration_delta("a5f7c9d2e4b6", head, graph) == 1


def test_failed_standalone_preflight_returns_only_allowlisted_stage_evidence(
    control, config, monkeypatch
) -> None:
    store = control.DeploymentStore(config)
    active = _active(control, config)
    store.seed_active(active)
    request = _request(control)
    _candidate(control, config, request)

    def run(command, **kwargs):
        if command == [str(config.engine_path)]:
            control.atomic_write_json(
                Path(kwargs["env"]["ACTIVATION_FAILURE_EVIDENCE_PATH"]),
                {
                    "schema_version": 1,
                    "request_id": "preflight-only",
                    "target_sha": request.target_sha,
                    "stage": "class-zero-before",
                    "exit_code": 2,
                    "observed_at": "2026-09-12T00:00:00Z",
                },
            )
            return control.subprocess.CompletedProcess(
                command, 2, stdout="raw secret stdout", stderr="raw secret stderr"
            )
        return _live_revision_process(control, command, **kwargs)

    monkeypatch.setattr(control.subprocess, "run", run)

    with pytest.raises(control.PreflightFailure) as raised:
        control.DeploymentController(config).preflight(request.target_sha, request)

    assert raised.value.evidence is not None
    assert raised.value.evidence["failed_stage"] == "class-zero-before"
    assert "secret" not in json.dumps(raised.value.evidence)
    assert list(config.requests_dir.iterdir()) == []


def test_controller_accepts_only_sanctioned_mutation_lock_failure_evidence(
    control, config
) -> None:
    controller = control.DeploymentController(config)
    request = control.asdict(_request(control))
    evidence = controller._engine_failure_evidence_path(request["request_id"])
    evidence.parent.mkdir(parents=True)
    control.atomic_write_json(
        evidence,
        {
            "schema_version": 1,
            "request_id": request["request_id"],
            "target_sha": request["target_sha"],
            "stage": "mutation-lock",
            "exit_code": 2,
            "observed_at": "2026-09-03T00:00:00Z",
        },
    )

    accepted = controller._load_engine_failure_evidence(request, expected_exit_code=2)

    assert accepted is not None
    assert accepted["stage"] == "mutation-lock"


def test_finalization_updates_compatibility_views_and_ledger(control, config) -> None:
    store = control.DeploymentStore(config)
    old = _active(control, config)
    store.seed_active(old)
    request = _request(control)
    store.prepare_request(request, previous_active_sha=old.active_sha)
    store.transition(request.request_id, "ACTIVATING", phase="activation")
    receipt = config.receipts_dir / f"{request.request_id}.json"
    receipt.parent.mkdir(parents=True, exist_ok=True)
    receipt.write_text('{"schema_version":1}\n', encoding="utf-8")
    new = _active(control, config, request.target_sha)
    new = replace(
        new,
        activation_request_id=request.request_id,
        activation_workflow={"run_id": 100, "run_attempt": 1},
        previous_active_sha=old.active_sha,
        receipt_reference=str(receipt),
        receipt_sha256=control.sha256_file(receipt),
    )

    store.finalize_active(request.request_id, new)

    assert store.load_active() == new
    assert config.active_link.resolve() == Path(new.active_release_directory)
    assert control.read_env_file(config.active_env)["release_sha"] == new.active_sha
    assert store.load_request(request.request_id)["state"] == "ACTIVE"


def test_already_active_request_finishes_without_worker_dispatch(
    control, config
) -> None:
    store = control.DeploymentStore(config)
    active = _active(control, config)
    store.seed_active(active)
    controller = control.DeploymentController(config, dispatch_worker=lambda _: None)
    request = _request(control, target=active.active_sha)

    result = controller.start(request, candidate_verifier=lambda *_: {})

    assert result["state"] == "ACTIVE"
    assert result["phase"] == "ALREADY_ACTIVE"
    assert result["worker_dispatched"] is False


def test_runner_disconnect_leaves_durable_request_for_worker_ack(control, config) -> None:
    store = control.DeploymentStore(config)
    active = _active(control, config)
    store.seed_active(active)
    calls: list[str] = []
    controller = control.DeploymentController(
        config, dispatch_worker=lambda request_id: calls.append(request_id)
    )
    request = _request(control)

    result = controller.start(request, candidate_verifier=lambda *_: {})
    recovered = control.DeploymentStore(config).load_request(request.request_id)

    assert calls == [request.request_id]
    assert recovered == result
    assert recovered["request_id"] == request.request_id
    assert recovered["state"] == "PREPARED"
    assert recovered["worker_dispatched"] is False


def test_resume_dispatches_only_safe_inactive_finalization_recovery(
    control, config
) -> None:
    store = control.DeploymentStore(config)
    old = _active(control, config)
    store.seed_active(old)
    request = _request(control)
    store.prepare_request(request, previous_active_sha=old.active_sha)
    store.transition(request.request_id, "ACTIVATING", phase="engine")
    calls = []
    controller = control.DeploymentController(
        config,
        dispatch_worker=lambda request_id, *, rollback, finalize_only: calls.append(
            (request_id, rollback, finalize_only)
        ),
    )
    controller._worker_is_active = lambda _: False

    unchanged = controller.resume(request.request_id)
    assert unchanged["phase"] == "engine"
    assert calls == []

    store.mark_worker_dispatched(request.request_id)
    assert controller.resume(request.request_id)["phase"] == "engine"
    committed = _active(control, config, request.target_sha)
    control.atomic_write_json(config.active_ledger, control.asdict(committed))
    assert controller.resume(request.request_id)["phase"] == "engine"
    assert calls == []  # A matching SHA alone cannot identify a committed request.
    receipt = config.receipts_dir / f"{request.request_id}.json"
    receipt.write_bytes(b"{}")
    committed = replace(
        committed, activation_request_id=request.request_id,
        previous_active_sha=old.active_sha, receipt_reference=str(receipt),
        receipt_sha256=control.sha256_file(receipt),
        activation_workflow={"run_id": 100, "run_attempt": 1},
    )
    control.atomic_write_json(config.active_ledger, control.asdict(committed))
    recovered = controller.resume(request.request_id)
    assert recovered["worker_dispatched"] is True
    assert calls == [(request.request_id, False, True)]


def test_candidate_verifier_binds_receipt_source_ci_and_all_image_digests(
    control, config
) -> None:
    request = _request(control)
    _candidate(control, config, request)

    verified = control.verify_candidate(config, request.target_sha, request)

    assert verified["image_digests"]["nginx"] == control.NGINX_DIGEST
    assert verified["manifest_sha256"]


def test_candidate_verifier_rejects_tampered_release_file(control, config) -> None:
    request = _request(control)
    release = _candidate(control, config, request)
    (release / "docker/docker-compose.prod.yml").write_text(
        "services: {evil: {privileged: true}}\n", encoding="utf-8"
    )

    with pytest.raises(control.DeploymentError, match="checksum"):
        control.verify_candidate(config, request.target_sha, request)


def test_candidate_verifier_rejects_wrong_source_ci_authority(control, config) -> None:
    request = _request(control)
    _candidate(control, config, request)

    with pytest.raises(control.DeploymentError, match="source_ci_run_id"):
        control.verify_candidate(
            config,
            request.target_sha,
            replace(request, source_ci_run_id=request.source_ci_run_id + 1),
        )


def test_worker_finalizes_receipt_ledger_and_views_once(control, config) -> None:
    config = replace(config, backup_root=config.state_root.parent / "backups")
    store = control.DeploymentStore(config)
    active = replace(
        _active(control, config), database_revision="c3f8a1d6e9b2"
    )
    store.seed_active(active)
    request = _request(control)
    _candidate(control, config, request)
    store.prepare_request(request, previous_active_sha=active.active_sha)
    calls: list[str] = []
    controller = control.DeploymentController(config)

    def invoke(payload, candidate):
        assert config.mutation_lock.resolve() in control._HELD_LOCKS
        calls.append(payload["request_id"])
        _fake_engine_success(control, controller, payload, candidate)

    controller._invoke_engine = invoke

    result = controller.worker(request.request_id)
    duplicate = controller.worker(request.request_id)

    assert result["state"] == "ACTIVE"
    assert duplicate == result
    assert calls == [request.request_id]
    new_active = store.load_active()
    assert new_active.active_sha == request.target_sha
    assert new_active.previous_active_sha == active.active_sha
    assert new_active.receipt_reference is not None
    assert (
        control.sha256_file(Path(new_active.receipt_reference))
        == new_active.receipt_sha256
    )
    assert config.active_link.resolve() == config.releases_root / request.target_sha
    assert control.read_env_file(config.active_env)["release_sha"] == request.target_sha


def test_worker_accepts_external_migration_only_at_exact_candidate_head(
    control, config
) -> None:
    config = replace(config, backup_root=config.state_root.parent / "backups")
    store = control.DeploymentStore(config)
    active = _active(control, config)
    store.seed_active(active)
    request = _request(control)
    _candidate(control, config, request)
    store.prepare_request(request, previous_active_sha=active.active_sha)
    controller = control.DeploymentController(config)
    controller._invoke_engine = lambda payload, candidate: _fake_engine_success(
        control,
        controller,
        payload,
        candidate,
        database_revision="c3f8a1d6e9b2",
    )

    result = controller.worker(request.request_id)

    assert result["state"] == "ACTIVE"
    assert store.load_active().database_revision == "c3f8a1d6e9b2"


def test_worker_rejects_external_migration_not_at_candidate_head(
    control, config
) -> None:
    config = replace(config, backup_root=config.state_root.parent / "backups")
    store = control.DeploymentStore(config)
    active = _active(control, config)
    store.seed_active(active)
    request = _request(control)
    _candidate(control, config, request)
    store.prepare_request(request, previous_active_sha=active.active_sha)
    controller = control.DeploymentController(config)
    controller._invoke_engine = lambda payload, candidate: _fake_engine_success(
        control,
        controller,
        payload,
        candidate,
        database_revision="111111111111",
    )

    with pytest.raises(control.DeploymentError, match="candidate repository head"):
        controller.worker(request.request_id)

    assert store.load_active() == active
    assert store.load_request(request.request_id)["state"] == "FAILED"


def test_reconcile_external_migration_finalization_without_engine_or_cutover(
    control, config, monkeypatch
) -> None:
    config, store, active, request, controller = (
        _failed_external_migration_finalization(control, config)
    )
    monkeypatch.setattr(
        control, "_live_database_revision", lambda **_: "c3f8a1d6e9b2"
    )
    controller._invoke_engine = lambda *_: pytest.fail("engine must not run")

    result = controller.reconcile_activation(request.request_id)

    assert result["state"] == "ACTIVE"
    assert result["phase"] == "finalized"
    reconciled = store.load_active()
    assert reconciled.active_sha == request.target_sha
    assert reconciled.previous_active_sha == active.active_sha
    assert reconciled.database_revision == "c3f8a1d6e9b2"
    assert config.active_link.resolve() == config.releases_root / request.target_sha
    assert Path(reconciled.receipt_reference).is_file()


def test_reconcile_reuses_exact_existing_receipt(control, config, monkeypatch) -> None:
    config, store, active, request, controller = (
        _failed_external_migration_finalization(control, config)
    )
    request_payload = store.load_request(request.request_id)
    candidate = control.verify_candidate(
        config, request.target_sha, request, allow_activated=True
    )
    evidence = controller._load_engine_evidence(request_payload, candidate)
    receipt_path, receipt_digest = controller._write_receipt(
        request_payload, active, candidate, evidence
    )
    original = receipt_path.read_bytes()
    monkeypatch.setattr(
        control, "_live_database_revision", lambda **_: "c3f8a1d6e9b2"
    )

    result = controller.reconcile_activation(request.request_id)

    assert result["receipt_sha256"] == receipt_digest
    assert receipt_path.read_bytes() == original


def test_reconcile_rejects_changed_active_authority_without_mutation(
    control, config, monkeypatch
) -> None:
    config, store, active, request, controller = (
        _failed_external_migration_finalization(control, config)
    )
    changed = replace(active, active_sha="d" * 40)
    changed_release = config.releases_root / changed.active_sha
    changed_release.mkdir()
    manifest = changed_release / "release-manifest.env"
    manifest.write_text(f"release_sha={changed.active_sha}\n", encoding="utf-8")
    changed = replace(
        changed,
        active_release_directory=str(changed_release),
        manifest_sha256=control.sha256_file(manifest),
    )
    (changed_release / ".activated").write_text(
        f"{changed.manifest_sha256}\n", encoding="utf-8"
    )
    control.atomic_write_json(config.active_ledger, control.asdict(changed))
    store._write_compatibility_views(changed)
    monkeypatch.setattr(
        control, "_live_database_revision", lambda **_: "c3f8a1d6e9b2"
    )

    with pytest.raises(control.DeploymentError, match="changed after"):
        controller.reconcile_activation(request.request_id)

    assert store.load_active() == changed
    assert store.load_request(request.request_id)["state"] == "FAILED"
    assert not (config.receipts_dir / f"{request.request_id}.json").exists()


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("state", "ACTIVE"),
        ("phase", "internal-health"),
        ("operation", "rollback"),
        ("target_sha", "d" * 40),
        ("failure", {"code": "activation-failed", "message": "Other failure."}),
    ],
)
def test_reconcile_rejects_unrelated_failed_requests_without_mutation(
    control, config, monkeypatch, field, value
) -> None:
    config, store, active, request, controller = (
        _failed_external_migration_finalization(control, config)
    )
    payload = store.load_request(request.request_id)
    payload[field] = value
    control.atomic_write_json(store._request_path(request.request_id), payload)
    monkeypatch.setattr(
        control, "_live_database_revision", lambda **_: "c3f8a1d6e9b2"
    )

    with pytest.raises(control.DeploymentError):
        controller.reconcile_activation(request.request_id)

    assert store.load_active() == active
    assert not (config.receipts_dir / f"{request.request_id}.json").exists()


def test_reconcile_rejects_newer_request_without_mutation(
    control, config, monkeypatch
) -> None:
    config, store, active, request, controller = (
        _failed_external_migration_finalization(control, config)
    )
    newer = _request(control, target="d" * 40, request_id="activation-101-1")
    store.prepare_request(newer, previous_active_sha=active.active_sha)
    payload = store.load_request(newer.request_id)
    payload["created_at"] = "2099-01-01T00:00:00Z"
    control.atomic_write_json(store._request_path(newer.request_id), payload)
    monkeypatch.setattr(
        control, "_live_database_revision", lambda **_: "c3f8a1d6e9b2"
    )

    with pytest.raises(control.DeploymentError, match="newer production"):
        controller.reconcile_activation(request.request_id)

    assert store.load_active() == active
    assert not (config.receipts_dir / f"{request.request_id}.json").exists()


@pytest.mark.parametrize(
    ("kind", "message"),
    [
        ("missing-evidence", "engine evidence"),
        ("missing-marker", "marker"),
        ("symlink-marker", "marker"),
        ("partial-evidence", "unexpected schema"),
        ("target-mismatch", "target disagrees"),
        ("changed-database", "changed during activation"),
        ("wrong-head", "candidate repository head"),
        ("health-red", "not green and stable"),
        ("restart-unstable", "not green and stable"),
        ("critical-errors", "not green and stable"),
        ("engine-failure", "engine failure evidence"),
        ("live-drift", "Live database revision"),
        ("conflicting-receipt", "receipt conflicts"),
    ],
)
def test_reconcile_evidence_failures_are_non_mutating(
    control, config, monkeypatch, kind, message
) -> None:
    config, store, active, request, controller = (
        _failed_external_migration_finalization(control, config)
    )
    evidence_path = controller._engine_evidence_path(request.request_id)
    marker = config.releases_root / request.target_sha / ".activated"
    if kind == "missing-evidence":
        evidence_path.unlink()
    elif kind == "missing-marker":
        marker.unlink()
    elif kind == "symlink-marker":
        marker_value = marker.read_text(encoding="utf-8")
        marker.unlink()
        marker_target = marker.with_name("marker-target")
        marker_target.write_text(marker_value, encoding="utf-8")
        marker.symlink_to(marker_target)
    elif kind in {
        "partial-evidence",
        "target-mismatch",
        "changed-database",
        "wrong-head",
        "health-red",
        "restart-unstable",
        "critical-errors",
    }:
        evidence = json.loads(evidence_path.read_text(encoding="utf-8"))
        if kind == "partial-evidence":
            del evidence["completed_at"]
        elif kind == "target-mismatch":
            evidence["target_sha"] = "d" * 40
        elif kind == "changed-database":
            evidence["database_revision_after"] = "111111111111"
        elif kind == "wrong-head":
            evidence["database_revision_before"] = "111111111111"
            evidence["database_revision_after"] = "111111111111"
        elif kind == "health-red":
            evidence["health_outcome"] = "red"
        elif kind == "restart-unstable":
            evidence["restart_stability"] = "unstable"
        else:
            evidence["critical_error_count"] = 1
        control.atomic_write_json(evidence_path, evidence)
    elif kind == "engine-failure":
        controller._engine_failure_evidence_path(request.request_id).write_text(
            "present\n", encoding="utf-8"
        )
    elif kind == "conflicting-receipt":
        config.receipts_dir.mkdir(parents=True, exist_ok=True)
        control.atomic_write_json(
            config.receipts_dir / f"{request.request_id}.json", {"conflict": True}
        )
    live_revision = "111111111111" if kind == "live-drift" else "c3f8a1d6e9b2"
    monkeypatch.setattr(
        control, "_live_database_revision", lambda **_: live_revision
    )

    with pytest.raises(control.DeploymentError, match=message):
        controller.reconcile_activation(request.request_id)

    assert store.load_active() == active
    assert store.load_request(request.request_id)["state"] == "FAILED"


def test_reconcile_rejects_runtime_or_health_instability_before_writes(
    control, config, monkeypatch
) -> None:
    config, store, active, request, controller = (
        _failed_external_migration_finalization(control, config)
    )
    monkeypatch.setattr(
        control, "_live_database_revision", lambda **_: "c3f8a1d6e9b2"
    )
    controller._verify_runtime = lambda _: {
        "pastexam-backend": {"restart_count": 1}
    }

    with pytest.raises(control.DeploymentError, match="restarted"):
        controller.reconcile_activation(request.request_id)

    assert store.load_active() == active
    assert store.load_request(request.request_id)["state"] == "FAILED"
    assert not (config.receipts_dir / f"{request.request_id}.json").exists()


@pytest.mark.parametrize("failure", ["runtime", "health"])
def test_reconcile_rejects_candidate_runtime_or_health_failure_before_writes(
    control, config, monkeypatch, failure
) -> None:
    config, store, active, request, controller = (
        _failed_external_migration_finalization(control, config)
    )
    monkeypatch.setattr(
        control, "_live_database_revision", lambda **_: "c3f8a1d6e9b2"
    )
    if failure == "runtime":
        controller._verify_runtime = lambda _: (_ for _ in ()).throw(
            control.DeploymentError("candidate runtime image mismatch")
        )
    else:
        controller._verify_current_health = lambda: (_ for _ in ()).throw(
            control.DeploymentError("candidate runtime health red")
        )

    with pytest.raises(control.DeploymentError, match=failure):
        controller.reconcile_activation(request.request_id)

    assert store.load_active() == active
    assert store.load_request(request.request_id)["state"] == "FAILED"
    assert not (config.receipts_dir / f"{request.request_id}.json").exists()


def test_reconcile_lock_contention_is_non_mutating(control, config) -> None:
    config, store, active, request, controller = (
        _failed_external_migration_finalization(control, config)
    )

    with control.MutationLock(config.mutation_lock), pytest.raises(
        control.DeploymentError, match="Another production mutation"
    ):
        controller.reconcile_activation(request.request_id)

    assert store.load_active() == active
    assert store.load_request(request.request_id)["state"] == "FAILED"


def test_worker_failure_is_durable_and_does_not_update_active(control, config) -> None:
    config = replace(config, backup_root=config.state_root.parent / "backups")
    store = control.DeploymentStore(config)
    active = _active(control, config)
    store.seed_active(active)
    request = _request(control)
    _candidate(control, config, request)
    store.prepare_request(request, previous_active_sha=active.active_sha)
    controller = control.DeploymentController(config)

    def fail_engine(*_):
        raise control.DeploymentError("simulated health failure")

    controller._invoke_engine = fail_engine

    with pytest.raises(control.DeploymentError, match="health failure"):
        controller.worker(request.request_id)

    failed = store.load_request(request.request_id)
    assert failed["state"] == "FAILED"
    assert failed["failure"]["code"] == "activation-failed"
    assert set(failed["failure"]) == {"code", "message"}
    assert controller.resume(request.request_id) == failed
    assert store.load_active() == active


def test_engine_failure_evidence_is_sanitized_durable_and_fail_closed(
    control, config, monkeypatch
) -> None:
    secret = "THIS_MUST_NOT_ENTER_DURABLE_REQUEST_EVIDENCE"
    config = replace(config, backup_root=config.state_root.parent / "backups")
    store = control.DeploymentStore(config)
    active = _active(control, config)
    store.seed_active(active)
    request = _request(control)
    _candidate(control, config, request)
    store.prepare_request(request, previous_active_sha=active.active_sha)
    controller = control.DeploymentController(config)

    def fail_engine(command, **kwargs):
        environment = kwargs["env"]
        control.atomic_write_json(
            Path(environment["ACTIVATION_FAILURE_EVIDENCE_PATH"]),
            {
                "schema_version": 1,
                "request_id": request.request_id,
                "target_sha": request.target_sha,
                "stage": "postgres-backup",
                "exit_code": 17,
                "observed_at": "2026-09-02T12:12:23Z",
            },
        )
        return control.subprocess.CompletedProcess(
            command, 17, stdout=f"stdout {secret}", stderr=f"stderr {secret}"
        )

    monkeypatch.setattr(control.subprocess, "run", fail_engine)

    with pytest.raises(
        control.DeploymentError,
        match="failed closed at stage 'postgres-backup' with exit code 17",
    ):
        controller.worker(request.request_id)

    failed = store.load_request(request.request_id)
    request_source = (config.requests_dir / f"{request.request_id}.json").read_text(
        encoding="utf-8"
    )
    failure_source = controller._engine_failure_evidence_path(
        request.request_id
    ).read_text(encoding="utf-8")
    assert failed["state"] == "FAILED"
    assert failed["failure"] == {
        "code": "activation-failed",
        "message": (
            "The production activation engine failed closed at stage "
            "'postgres-backup' with exit code 17."
        ),
    }
    assert secret not in request_source
    assert secret not in failure_source
    assert store.load_active() == active


@pytest.mark.parametrize(
    "evidence_update",
    [
        None,
        {"stage": "candidate-controlled-stage"},
        {"exit_code": 18},
        {"unexpected": "THIS_MUST_NOT_ENTER_DURABLE_REQUEST_EVIDENCE"},
    ],
    ids=["missing", "unknown-stage", "exit-mismatch", "unexpected-field"],
)
def test_invalid_engine_failure_evidence_uses_generic_fallback(
    control, config, monkeypatch, evidence_update
) -> None:
    secret = "THIS_MUST_NOT_ENTER_DURABLE_REQUEST_EVIDENCE"
    config = replace(config, backup_root=config.state_root.parent / "backups")
    store = control.DeploymentStore(config)
    active = _active(control, config)
    store.seed_active(active)
    request = _request(control)
    _candidate(control, config, request)
    store.prepare_request(request, previous_active_sha=active.active_sha)
    controller = control.DeploymentController(config)

    def fail_engine(command, **kwargs):
        if evidence_update is not None:
            payload = {
                "schema_version": 1,
                "request_id": request.request_id,
                "target_sha": request.target_sha,
                "stage": "postgres-backup",
                "exit_code": 17,
                "observed_at": "2026-09-02T12:12:23Z",
            }
            payload.update(evidence_update)
            control.atomic_write_json(
                Path(kwargs["env"]["ACTIVATION_FAILURE_EVIDENCE_PATH"]), payload
            )
        return control.subprocess.CompletedProcess(
            command, 17, stdout=secret, stderr=secret
        )

    monkeypatch.setattr(control.subprocess, "run", fail_engine)

    with pytest.raises(
        control.DeploymentError,
        match=r"^The production activation engine failed closed\.$",
    ):
        controller.worker(request.request_id)

    failed = store.load_request(request.request_id)
    request_source = (config.requests_dir / f"{request.request_id}.json").read_text(
        encoding="utf-8"
    )
    assert failed["state"] == "FAILED"
    assert failed["failure"] == {
        "code": "activation-failed",
        "message": "The production activation engine failed closed.",
    }
    assert secret not in request_source
    assert store.load_active() == active


def _rollback_setup(control, config):
    target_sha = "c" * 40
    current_sha = "d" * 40
    request = replace(
        _request(control, target=target_sha, request_id="rollback-100-1"),
        operation="rollback",
    )
    target = _candidate(control, config, request, legacy_nginx=True)
    target_manifest = control.sha256_file(target / "release-manifest.env")
    (target / ".activated").write_text(f"{target_manifest}\n", encoding="utf-8")
    active = replace(
        _active(control, config, current_sha),
        previous_active_sha=target_sha,
    )
    store = control.DeploymentStore(config)
    store.seed_active(active)
    return store, active, request


def test_separate_rollback_worker_is_exact_previous_sha_and_revision_safe(
    control, config
) -> None:
    config = replace(config, backup_root=config.state_root.parent / "backups")
    store, active, request = _rollback_setup(control, config)
    dispatched: list[str] = []
    controller = control.DeploymentController(
        config, dispatch_worker=lambda request_id, **_: dispatched.append(request_id)
    )
    controller.preflight = lambda target, contract: control.verify_candidate(
        config, target, contract, allow_activated=True
    )
    prepared = controller.rollback_start(request)

    def invoke(payload, candidate):
        _fake_engine_success(
            control,
            controller,
            payload,
            candidate,
            database_revision=active.database_revision,
        )

    controller._invoke_engine = invoke
    result = controller.rollback_worker(request.request_id)

    assert prepared["worker_dispatched"] is False
    assert result["worker_dispatched"] is True
    assert dispatched == [request.request_id]
    assert result["state"] == "ROLLED_BACK"
    rolled_back = store.load_active()
    assert rolled_back.active_sha == request.target_sha
    assert rolled_back.previous_active_sha == active.active_sha
    receipt = json.loads(
        Path(rolled_back.receipt_reference).read_text(encoding="utf-8")
    )
    assert receipt["kind"] == "production-rollback"
    assert receipt["rollback_from_sha"] == active.active_sha
    assert receipt["rollback_to_sha"] == request.target_sha


def test_rollback_revision_mismatch_fails_without_ledger_change(
    control, config
) -> None:
    config = replace(config, backup_root=config.state_root.parent / "backups")
    store, active, request = _rollback_setup(control, config)
    store.prepare_request(request, previous_active_sha=active.active_sha)
    controller = control.DeploymentController(config)

    def invoke(payload, candidate):
        _fake_engine_success(
            control,
            controller,
            payload,
            candidate,
            database_revision="different-revision",
        )

    controller._invoke_engine = invoke

    with pytest.raises(control.DeploymentError, match="ledger database revision"):
        controller.rollback_worker(request.request_id)

    assert store.load_active() == active
    assert store.load_request(request.request_id)["state"] == "FAILED"


def test_receipt_failure_preserves_recoverable_state_and_does_not_rerun_engine(
    control, config, monkeypatch
) -> None:
    monkeypatch.setattr(control, "_live_database_revision", lambda **kw: "c3f8a1d6e9b2")
    config = replace(config, backup_root=config.state_root.parent / "backups")
    store = control.DeploymentStore(config)
    active = _active(control, config)
    store.seed_active(active)
    request = _request(control)
    _candidate(control, config, request)
    store.prepare_request(request, previous_active_sha=active.active_sha)
    controller = control.DeploymentController(config)
    engine_calls: list[str] = []

    def invoke(payload, candidate):
        engine_calls.append(payload["request_id"])
        _fake_engine_success(
            control, controller, payload, candidate,
            started_at=payload["created_at"], completed_at=control.utc_now(),
        )

    controller._invoke_engine = invoke
    original_write_receipt = controller._write_receipt
    controller._write_receipt = lambda *_: (_ for _ in ()).throw(
        control.DeploymentError("simulated receipt storage failure")
    )

    with pytest.raises(control.DeploymentError, match="receipt storage"):
        controller.worker(request.request_id)

    recoverable = store.load_request(request.request_id)
    assert recoverable["state"] == "ACTIVATING"
    assert recoverable["phase"] == "finalization-retry-required"
    assert store.load_active() == active

    controller._write_receipt = original_write_receipt
    result = controller.worker(request.request_id)

    assert result["state"] == "ACTIVE"
    assert engine_calls == [request.request_id]


def test_crash_after_ledger_commit_reconciles_views_without_rerunning_engine(
    control, config
) -> None:
    config = replace(config, backup_root=config.state_root.parent / "backups")
    store = control.DeploymentStore(config)
    active = _active(control, config)
    store.seed_active(active)
    request = _request(control)
    _candidate(control, config, request)
    store.prepare_request(request, previous_active_sha=active.active_sha)
    controller = control.DeploymentController(config)
    engine_calls: list[str] = []

    def invoke(payload, candidate):
        engine_calls.append(payload["request_id"])
        _fake_engine_success(control, controller, payload, candidate)

    controller._invoke_engine = invoke
    original_views = controller.store._write_compatibility_views
    controller.store._write_compatibility_views = lambda *_: (_ for _ in ()).throw(
        control.DeploymentError("simulated compatibility-view crash")
    )

    with pytest.raises(control.DeploymentError, match="compatibility-view crash"):
        controller.worker(request.request_id)

    committed = store.load_active()
    assert committed.active_sha == request.target_sha
    assert (
        store.load_request(request.request_id)["phase"] == "finalization-retry-required"
    )
    assert config.active_link.resolve() == Path(active.active_release_directory)

    controller.store._write_compatibility_views = original_views
    result = controller.worker(request.request_id)

    assert result["state"] == "ACTIVE"
    assert result["phase"] == "finalized-recovery"
    assert config.active_link.resolve() == Path(committed.active_release_directory)
    assert engine_calls == [request.request_id]


def _historical(control, config, monkeypatch, *, older=False):
    # Build two real controller transitions in the isolated store. Nothing on
    # the test machine is inspected or deployed.
    config = replace(config, backup_root=config.state_root.parent / "backups")
    controller = control.DeploymentController(config, dispatch_worker=lambda *a, **k: None)
    store = controller.store
    store.seed_active(replace(_active(control, config), database_revision="c3f8a1d6e9b2"))
    target, source, activated, attempt = (
        ("30b37e2ca2efd11e662c122b9c0cc888f5590596", 35446646324, 35450514899, 2)
        if older else
        ("a67eccf55dd3b9fec5392972334d94312fd835f3", 35482683696, 37095395635, 1)
    )
    retained = control.RequestContract(
        1, f"activation-{activated}", "activate", target, source, 1, activated, attempt
    )
    controller.preflight = lambda sha, req: control.verify_candidate(config, sha, req)
    controller._invoke_engine = lambda payload, candidate: _fake_engine_success(
        control, controller, payload, candidate,
        started_at=payload["created_at"], completed_at=control.utc_now(),
    )
    # Prior activations must predate this request even with a seconds-only clock.
    with monkeypatch.context() as history:
        history.setattr(control, "utc_now", lambda: "2020-12-31T00:00:00Z")
        for op in (retained, _request(control)):
            _candidate(control, config, op, preparation=op.source_ci_run_id)
            controller.start(op)
            assert controller.worker(op.request_id)["state"] == "ACTIVE"
    ledger = store.load_active()
    receipt = config.receipts_dir / f"{retained.request_id}.json"
    candidate = json.loads(
        (config.releases_root / target / "candidate-receipt.json").read_bytes()
    )
    now = int(time.time())
    monkeypatch.setattr(
        control, "utc_now", lambda: datetime.fromtimestamp(int(time.time()), UTC).isoformat()
    )
    statement = {
        "schema_version": 1, "scope": "production-historical-rollback-v1",
        "repository": "NTHU-Physics-SA-IT/PhysArchive", "main_sha": "c" * 40,
        "actor": "operator-a", "policy_sha256": "7" * 64, "issued_at": now,
        "expires_at": now + 1800, "active_sha": ledger.active_sha,
        "active_receipt_sha256": ledger.receipt_sha256, "target_sha": target,
        "source_ci_run_id": source, "source_ci_run_attempt": 1,
        "database_revision": ledger.database_revision,
        "manifest_sha256": candidate["release_manifest_sha256"],
        "candidate_receipt_sha256": control.sha256_file(
            config.releases_root / target / "candidate-receipt.json"
        ),
        "package_sha256": candidate["package_sha256"],
        "image_digests": candidate["image_digests"], "activation_request_id": retained.request_id,
        "activation_receipt_sha256": control.sha256_file(receipt),
        "evidence_sha256": "8" * 64, "original_ci_artifacts_available": False,
        "original_archive_verified": False,
    }
    authorization = config.state_root / "historical-rollback.json"
    control.atomic_write_json(authorization, statement)
    request = control.RequestContract(
        1, "history-" + control.sha256_file(authorization), "rollback", target, source, 1, 101, 1
    )
    controller.preflight = lambda sha, req: control.verify_candidate(
        config, sha, req, allow_activated=True
    )
    monkeypatch.setattr(control, "_live_database_revision", lambda **kw: ledger.database_revision)

    def inspect_image(command, **kwargs):
        assert command[:3] == ["docker", "image", "inspect"]
        assert "@sha256:" in command[-1] and "--format" in command
        assert kwargs["timeout"] <= 15
        return subprocess.CompletedProcess(command, 0, "linux/amd64\n", "")

    monkeypatch.setattr(control.subprocess, "run", inspect_image)
    return controller, request, authorization, statement


@pytest.mark.parametrize("older", [False, True])
def test_historical_readonly_check_and_single_consumption(control, config, monkeypatch, older):
    c, req, path, _ = _historical(control, config, monkeypatch, older=older)
    before = {p: p.read_bytes() for p in config.state_root.rglob("*") if p.is_file()}
    assert c.historical_check(req) == {
        "schema_version": 1, "outcome": "historical-match", "request_id": req.request_id,
    }
    assert before == {p: p.read_bytes() for p in config.state_root.rglob("*") if p.is_file()}
    with control.MutationLock(config.mutation_lock), pytest.raises(control.DeploymentError):
        c.historical_start(req)
    assert c.historical_start(req)["state"] == "PREPARED"
    with pytest.raises(control.DeploymentError):
        c.historical_start(req)
    assert (config.requests_dir / f"{req.request_id}.checkpoint").read_bytes() == path.read_bytes()
    result = c.rollback_worker(req.request_id)
    assert result["state"] == "ROLLED_BACK"
    assert c.rollback_worker(req.request_id) == result
    assert c.store.load_active().active_sha == req.target_sha


@pytest.mark.parametrize("field,value", [
    ("schema_version", True), ("extra", 0), ("main_sha", "none"),
    ("scope", "offline-test"), ("actor", "bot[bot]"), ("policy_sha256", None),
    ("active_sha", "e" * 40), ("active_receipt_sha256", "1" * 64),
    ("source_ci_run_attempt", True), ("source_ci_run_id", 43),
    ("activation_receipt_sha256", "1" * 64), ("activation_request_id", "activation-1234"),
    ("manifest_sha256", "1" * 64), ("candidate_receipt_sha256", "1" * 64),
    ("package_sha256", "1" * 64), ("database_revision", "0" * 12),
    ("image_digests", {}), ("expires_at", 0), ("original_archive_verified", True),
    ("original_ci_artifacts_available", 0), ("evidence_sha256", "none"),
])
def test_historical_statement_requires_exact_authority(control, config, monkeypatch, field, value):
    c, req, path, statement = _historical(control, config, monkeypatch)
    control.atomic_write_json(path, {**statement, field: value})
    wrong = replace(req, request_id="history-" + control.sha256_file(path))
    with pytest.raises(control.DeploymentError):
        c.historical_check(wrong)


@pytest.mark.parametrize("kind", [
    "missing", "mode", "hardlink", "symlink", "oversize", "changed", "not-canonical",
    "future", "expired", "owner", "marker-missing", "marker-malformed", "marker-symlink",
    "missing-activation", "db-drift", "image-missing", "image-arch", "image-timeout",
])
def test_historical_checkpoint_and_retention_controls(control, config, monkeypatch, kind):
    c, req, path, statement = _historical(control, config, monkeypatch)
    marker = config.releases_root / req.target_sha / ".activated"
    if kind == "missing":
        path.unlink()
    elif kind == "mode":
        path.chmod(0o644)
    elif kind == "hardlink":
        os.link(path, path.with_suffix(".link"))
    elif kind == "symlink":
        path.symlink_to(path.rename(path.with_suffix(".original")))
    elif kind == "oversize":
        path.write_bytes(b" " * 16385)
    elif kind == "changed":
        control.atomic_write_json(path, {**statement, "main_sha": "d" * 40})
    elif kind == "not-canonical":
        path.write_bytes(path.read_bytes() + b"\n")
        req = replace(req, request_id="history-" + control.sha256_file(path))
    elif kind in ("future", "expired"):
        issued = int(time.time()) + (500 if kind == "future" else -1800)
        control.atomic_write_json(path, {**statement, "issued_at": issued, "expires_at": issued + 1800})
        req = replace(req, request_id="history-" + control.sha256_file(path))
    elif kind == "owner":
        monkeypatch.setattr(control.os, "geteuid", lambda: path.stat().st_uid + 1)
    elif kind == "marker-missing":
        marker.unlink()
    elif kind == "marker-malformed":
        marker.write_bytes(marker.read_bytes().rstrip())
    elif kind == "marker-symlink":
        marker.symlink_to(marker.rename(marker.with_suffix(".original")))
    elif kind == "missing-activation":
        (config.receipts_dir / (statement["activation_request_id"] + ".json")).unlink()
    elif kind == "db-drift":
        monkeypatch.setattr(control, "_live_database_revision", lambda **kw: "1" * 12)
    else:
        def unavailable(command, **kwargs):
            if kind == "image-timeout":
                raise subprocess.TimeoutExpired(command, 10)
            return subprocess.CompletedProcess(command, int(kind == "image-missing"), "linux/arm64\n", "")
        monkeypatch.setattr(control.subprocess, "run", unavailable)
    with pytest.raises(control.DeploymentError):
        c.historical_start(req)
    assert not (config.requests_dir / f"{req.request_id}.json").exists()


def test_historical_normal_and_historical_paths_disjoint(control, config, monkeypatch):
    c, req, path, _ = _historical(control, config, monkeypatch)
    regular = replace(req, request_id="rollback-101")
    for bad in (regular, req):
        with pytest.raises(control.DeploymentError):
            c.rollback_start(bad)
    with pytest.raises(control.DeploymentError):
        c.start(replace(req, operation="activate"))
    for bad in (regular, replace(req, workflow_run_attempt=2), replace(req, target_sha="e" * 40)):
        with pytest.raises(control.DeploymentError):
            c.historical_start(bad)
    c.store.prepare_request(regular, previous_active_sha=c.store.load_active().active_sha)
    with pytest.raises(control.DeploymentError):
        c.rollback_worker(regular.request_id)


@pytest.mark.parametrize("stage", ["preflight", "worker", "worker-expiry", "marker", "db", "checkpoint"])
def test_historical_rechecks_before_dispatch_and_engine(control, config, monkeypatch, stage):
    c, req, path, statement = _historical(control, config, monkeypatch)
    before = c.store.load_active()
    c._invoke_engine = lambda *args: pytest.fail("engine must not run")
    if stage == "preflight":
        preflight = c.preflight
        def revoked(*args):
            result = preflight(*args)
            path.unlink()
            return result
        c.preflight = revoked
        with pytest.raises(control.DeploymentError):
            c.historical_start(req)
        assert not (config.requests_dir / f"{req.request_id}.json").exists()
    else:
        c.historical_start(req)
        if stage == "worker":
            path.unlink()
        elif stage == "worker-expiry":
            monkeypatch.setattr(control.time, "time", lambda: statement["expires_at"])
        elif stage == "marker":
            (config.releases_root / req.target_sha / ".activated").unlink()
        elif stage == "checkpoint":
            (config.requests_dir / f"{req.request_id}.checkpoint").unlink()
        elif stage == "db":
            monkeypatch.setattr(control, "_live_database_revision", lambda **kw: "1" * 12)
        with pytest.raises(control.DeploymentError):
            c.rollback_worker(req.request_id)
    assert c.store.load_active() == before


@pytest.mark.parametrize("failure", [None, "old-runtime", "restarted", "db", "old-receipt"])
def test_historical_finalization_retry_does_not_authorize_new_engine(
    control, config, monkeypatch, failure
):
    c, req, path, _ = _historical(control, config, monkeypatch)
    c.historical_start(req)
    prior = c.store.load_active()
    observed = []

    def verify_before(record):
        assert record == prior
        observed.append(record.active_sha)
        return {}

    c._verify_runtime = verify_before
    write = c._write_receipt

    def crash(*args):
        raise control.DeploymentError("simulated receipt failure")

    c._write_receipt = crash
    with pytest.raises(control.DeploymentError, match="simulated receipt failure"):
        c.rollback_worker(req.request_id)
    assert observed == [prior.active_sha]
    assert c.store.load_active() == prior
    c._write_receipt = write
    path.unlink()
    c._invoke_engine = lambda *args: pytest.fail("no retry of engine")
    c._worker_is_active = lambda _: False
    c.store.mark_worker_dispatched = lambda *_: pytest.fail("no stale dispatch write")

    def verify_after(record):
        assert record.active_sha == req.target_sha
        assert record.previous_active_sha == prior.active_sha
        assert record.active_release_directory == str(config.releases_root / req.target_sha)
        assert record.manifest_sha256 == control.sha256_file(
            config.releases_root / req.target_sha / "release-manifest.env"
        )
        assert record.activation_request_id == req.request_id
        observed.append(record.active_sha)
        if failure == "old-runtime":
            raise control.DeploymentError("runtime still on old release")
        return {"backend": {"restart_count": int(failure == "restarted")}}

    c._verify_runtime = verify_after
    if failure == "db":
        monkeypatch.setattr(control, "_live_database_revision", lambda **kw: "1" * 12)
    if failure == "old-receipt":
        Path(prior.receipt_reference).write_bytes(b"{}\n")
    assert c.resume(req.request_id)["phase"] == "finalization-retry-required"
    if failure:
        with pytest.raises(control.DeploymentError):
            c.rollback_worker(req.request_id)
        assert c.store.load_active() == prior
        assert not (config.receipts_dir / (req.request_id + ".json")).exists()
    else:
        assert c.rollback_worker(req.request_id)["state"] == "ROLLED_BACK"
        # Check the target before dispatch and again under the worker lock.
        assert observed == [prior.active_sha, req.target_sha, req.target_sha]
        assert c.store.load_active().active_sha == req.target_sha


def test_historical_resume_dispatch_failure_cannot_rewrite_request(control, config, monkeypatch):
    c, req, _, _ = _historical(control, config, monkeypatch)
    c.historical_start(req)
    # An invented phase without a completed engine must not dispatch at all.
    def interrupted(*args):
        raise control.DeploymentError("interrupted receipt")

    with monkeypatch.context() as failure:
        failure.setattr(c, "_write_receipt", interrupted)
        with pytest.raises(control.DeploymentError, match="interrupted receipt"):
            c.rollback_worker(req.request_id)
    state = c.store.load_request(req.request_id)
    assert state["phase"] == "finalization-retry-required"
    c._worker_is_active = lambda _: False

    def failed_dispatch(*args, **kwargs):
        raise control.DeploymentError("dispatch error")

    c.dispatch_worker = failed_dispatch
    with pytest.raises(control.DeploymentError, match="dispatch error"):
        c.resume(req.request_id)
    assert c.store.load_request(req.request_id) == state


def test_historical_cli_only_emits_safe_check(control, config, monkeypatch, capsys):
    c, req, path, _ = _historical(control, config, monkeypatch)
    monkeypatch.setattr(control, "_default_config", lambda: c.config)
    monkeypatch.setattr(sys, "argv", [
        str(CONTROL_PATH), "historical-check", req.target_sha, req.request_id,
        str(req.source_ci_run_id), "1", str(req.workflow_run_id), "1",
    ])
    assert control.main() == 0
    assert json.loads(capsys.readouterr().out) == {
        "schema_version": 1, "outcome": "historical-match", "request_id": req.request_id,
    }
    path.unlink()
    sys.argv[1] = "historical-start"
    assert control.main() == 2
    assert not capsys.readouterr().out


def test_historical_cannot_retry_ambiguously_interrupted_engine(control, config, monkeypatch):
    c, req, _, _ = _historical(control, config, monkeypatch)
    c.historical_start(req)
    c.store.transition(req.request_id, "ROLLING_BACK", phase="rollback-engine")
    c._invoke_engine = lambda *a: pytest.fail("ambiguous rollback may not retry")
    with pytest.raises(control.DeploymentError, match="Ambiguous"):
        c.rollback_worker(req.request_id)
    assert c.store.load_request(req.request_id)["state"] == "FAILED"


def test_historical_reload_live_authority_after_slow_queries(control, config, monkeypatch):
    c, req, path, _ = _historical(control, config, monkeypatch)
    c.historical_start(req)
    ledger = c.store.load_active()
    def revoke(*, docker):
        assert config.mutation_lock.resolve() in control._HELD_LOCKS
        path.unlink()
        return ledger.database_revision
    monkeypatch.setattr(control, "_live_database_revision", revoke)
    c._invoke_engine = lambda *a: pytest.fail("revoked checkpoint")
    with pytest.raises(control.DeploymentError, match="checkpoint unavailable"):
        c.rollback_worker(req.request_id)
    assert c.store.load_active() == ledger


def _historical_io_failure(control, config, monkeypatch, location, *, persistent):
    c, req, live, statement = _historical(control, config, monkeypatch)
    rid = req.request_id
    c.historical_start(req)
    old = c.store.load_active()
    receipt = config.receipts_dir / f"{rid}.json"
    fail_at = {"receipt": receipt, "ledger": config.active_ledger,
               "views": config.active_env, "request": c.store._request_path(rid)}[location]
    replace_file = os.replace
    failures = []

    def no_space(src, dst):
        if (Path(dst) == fail_at and (
            location != "request" or json.loads(Path(src).read_bytes())["state"] == "ROLLED_BACK"
        )) or (persistent and failures):
            failures.append(dst)
            raise OSError(errno.ENOSPC, "synthetic storage failure")
        return replace_file(src, dst)

    with monkeypatch.context() as storage:
        storage.setattr(os, "replace", no_space)
        with pytest.raises(control.DeploymentError, match="Historical finalization storage failure"):
            c.rollback_worker(rid)
    assert failures and failures[0] == fail_at
    assert len(failures) == (2 if persistent else 1)
    assert c.store.load_request(rid)["phase"] == (
        "rollback-engine" if persistent else "finalization-retry-required"
    )
    assert c._engine_evidence_path(rid).is_file()
    live.unlink()
    monkeypatch.setattr(control.time, "time", lambda: statement["expires_at"] + 1)
    c._invoke_engine = lambda *a: pytest.fail("retry must never cut over again")
    c._worker_is_active = lambda _: False
    calls = []
    def dispatch(key, *, rollback, finalize_only):
        assert finalize_only is True
        calls.append((key, rollback))

    c.dispatch_worker = dispatch
    return c, req, old, calls


@pytest.mark.parametrize("location", ["receipt", "ledger", "views", "request"])
@pytest.mark.parametrize("persistent", [False, True])
def test_historical_io_recovery_via_resume(control, config, monkeypatch, location, persistent):
    c, req, old, calls = _historical_io_failure(
        control, config, monkeypatch, location, persistent=persistent
    )
    rid = req.request_id
    if location in ("receipt", "ledger"):
        assert c.store.load_active() == old
    c.resume(rid)
    assert calls == [(rid, True)]
    assert c.rollback_worker(rid)["state"] == "ROLLED_BACK"
    after = c.store.load_active()
    assert after.active_sha == req.target_sha and after.previous_active_sha == old.active_sha
    c.store.verify_active_views(after)
    assert c.resume(rid)["receipt_sha256"] == after.receipt_sha256
    assert calls == [(rid, True)]


@pytest.mark.parametrize("persistent", [False, True])
@pytest.mark.parametrize("fault", [
    "missing", "corrupt", "failure", "checkpoint", "newer", "busy", "runtime", "db",
    "operation", "state", "phase", "undispatched", "receipt", "health", "backup", "cause",
])
def test_historical_io_recovery_needs_complete_proof(
    control, config, monkeypatch, fault, persistent
):
    c, req, old, calls = _historical_io_failure(
        control, config, monkeypatch, "receipt", persistent=persistent
    )
    rid = req.request_id
    evidence = c._engine_evidence_path(rid)
    receipt = config.receipts_dir / f"{rid}.json"
    if fault == "missing":
        evidence.unlink()
    elif fault == "corrupt":
        evidence.write_bytes(b"{}")
    elif fault == "failure":
        c._engine_failure_evidence_path(rid).write_bytes(b"{}")
    elif fault == "checkpoint":
        c._historical_copy(req).unlink()
    elif fault == "newer":
        c.store.prepare_request(_request(control, request_id="activation-newer"),
                                previous_active_sha=old.active_sha)
    elif fault == "busy":
        c._worker_is_active = lambda _: True
    elif fault == "runtime":
        c._verify_runtime = lambda _: {"backend": {"restart_count": 1}}
    elif fault == "db":
        monkeypatch.setattr(control, "_live_database_revision", lambda **kw: "a" * 12)
    elif fault == "receipt":
        receipt.write_bytes(b"{}")
    elif fault == "health":
        def down():
            raise control.DeploymentError("health unavailable")
        c._verify_current_health = down
    elif fault == "backup":
        Path(json.loads(evidence.read_bytes())["postgres_backup_metadata"]).unlink()
    else:
        row = c.store.load_request(rid)
        row.update({
            "operation": {"operation": "activate"},
            "state": {"state": "PREPARED"},
            "phase": {"phase": "engine"},
            "undispatched": {"worker_dispatched": False},
            "cause": {"failure": {"code": "rollback-failed", "message": "not a retry"}},
        }[fault])
        control.atomic_write_json(c.store._request_path(rid), row)
    before = c.store.load_request(rid)
    assert c.resume(rid) == before
    assert not calls and c.store.load_request(rid) == before
    assert c.store.load_active() == old
    if fault == "receipt":
        assert receipt.read_bytes() == b"{}"
    else:
        assert not receipt.exists()


def test_historical_io_rechecks_newer_request_after_dispatch(control, config, monkeypatch):
    c, req, old, calls = _historical_io_failure(
        control, config, monkeypatch, "receipt", persistent=True
    )
    c.resume(req.request_id)
    assert calls == [(req.request_id, True)]
    c.store.prepare_request(_request(control, request_id="activation-newer"),
                            previous_active_sha=old.active_sha)
    with pytest.raises(control.DeploymentError, match="newer production"):
        c.rollback_worker(req.request_id)
    assert c.store.load_active() == old
    assert not (config.receipts_dir / f"{req.request_id}.json").exists()


def test_historical_resume_rejects_unstarted_worker(control, config, monkeypatch):
    c, req, _, _ = _historical(control, config, monkeypatch)
    before = c.historical_start(req)
    c.dispatch_worker = lambda *a, **kw: pytest.fail("unexpected worker")
    c._worker_is_active = lambda _: False
    assert c.resume(req.request_id) == before
    c.store.transition(req.request_id, "ROLLING_BACK", phase="finalization-retry-required")
    assert c.resume(req.request_id)["state"] == "ROLLING_BACK"


@pytest.mark.parametrize("location", ["receipt", "request"])
@pytest.mark.parametrize("load,active,code,allowed", [
    ("not-found", "inactive", 0, True),
    ("not-found", "inactive", 4, False),
    ("loaded", "activating", 0, False),
    ("loaded", "active", 0, False),
    ("loaded", "deactivating", 0, False),
    ("loaded", "inactive", 0, False),
    ("loaded", "failed", 0, False),
    ("not-found", "activating", 0, False),
    ("unknown", "inactive", 0, False),
    ("not-found", "inactive\nActiveState=active", 0, False),
    ("not-found", "inactive", "timeout", False),
])
def test_historical_resume_requires_collected_unit(
    control, config, monkeypatch, location, load, active, code, allowed
):
    c, req, _, calls = _historical_io_failure(
        control, config, monkeypatch, location, persistent=True
    )
    del c._worker_is_active  # exercise the actual command contract, using fake responses
    inspect_image = control.subprocess.run
    seen = []

    def systemctl(command, **kwargs):
        if command[0] == "docker":
            return inspect_image(command, **kwargs)
        assert command[0] == config.systemctl
        assert command[-1] == f"pastexam-deployment-{req.request_id}.service"
        seen.append(command[1])
        if command[1] == "is-active":
            return subprocess.CompletedProcess(command, 3, "", "")
        assert command[1] == "show"
        assert "--property=LoadState" in command and "--property=ActiveState" in command
        if code == "timeout":
            raise subprocess.TimeoutExpired(command, kwargs["timeout"])
        body = f"ActiveState={active}\nLoadState={load}\n"
        return subprocess.CompletedProcess(command, code, body, "")

    monkeypatch.setattr(control.subprocess, "run", systemctl)
    c.resume(req.request_id)
    assert calls == ([(req.request_id, True)] if allowed else [])
    assert seen and set(seen) == {"show"}


@pytest.mark.parametrize("rid", ["activation-100", "rollback-100"])
@pytest.mark.parametrize("load,active,code,stderr,allowed", [
    ("not-found", "inactive", 0, "", True),
    ("not-found", "inactive", 0, "warning", False),
    ("not-found", "inactive", 4, "", False),
    ("loaded", "activating", 0, "", False),
    ("loaded", "inactive", 0, "", False),
    ("loaded", "active", 0, "", False),
    ("loaded", "deactivating", 0, "", False),
    ("not-found", "inactive\nActiveState=active", 0, "", False),
    ("not-found", "inactive", "timeout", "", False),
])
def test_ordinary_resume_requires_collected_unit(
    control, config, monkeypatch, rid, load, active, code, stderr, allowed
):
    def probe(command, **kwargs):
        assert command == [
            config.systemctl, "show", "--property=LoadState", "--property=ActiveState",
            f"pastexam-deployment-{rid}.service",
        ]
        if code == "timeout":
            raise subprocess.TimeoutExpired(command, kwargs["timeout"])
        body = f"ActiveState={active}\nLoadState={load}\n"
        return subprocess.CompletedProcess(command, code, body, stderr)

    monkeypatch.setattr(control.subprocess, "run", probe)
    assert control.DeploymentController(config)._worker_is_active(rid) is not allowed


@pytest.mark.parametrize("start,end,allowed", [(-1, 1, False), (2, 1, False), (0, 0, True)])
def test_historical_resume_requires_ordered_completion(
    control, config, monkeypatch, start, end, allowed
):
    c, req, old, calls = _historical_io_failure(
        control, config, monkeypatch, "receipt", persistent=True
    )
    created = datetime.fromisoformat(c.store.load_request(req.request_id)["created_at"])
    evidence = c._engine_evidence_path(req.request_id)
    row = json.loads(evidence.read_bytes())
    row["started_at"] = (created + timedelta(seconds=start)).isoformat()
    row["completed_at"] = (created + timedelta(seconds=end)).isoformat()
    control.atomic_write_json(evidence, row)
    c.resume(req.request_id)
    assert calls == ([(req.request_id, True)] if allowed else [])
    if allowed:
        # A later change between the resume poll and the worker must also be rejected.
        row["completed_at"] = (created - timedelta(seconds=1)).isoformat()
        control.atomic_write_json(evidence, row)
        with pytest.raises(control.DeploymentError, match="chronology"):
            c.rollback_worker(req.request_id)
    assert c.store.load_active() == old


def _ordinary_finalization_failure(control, config, monkeypatch, operation, location, fault):
    """Run one ordinary cutover, then fail an atomic write during finalization."""
    config = replace(
        config, backup_root=config.state_root.parent / "backups", runtime_verification=True
    )
    rollback = operation == "rollback"
    rid = "rollback-100" if rollback else "activation-100"
    request = replace(_request(control, request_id=rid), operation=operation)
    target = _candidate(control, config, request, preparation=request.source_ci_run_id)
    if rollback:
        digest = control.sha256_file(target / "release-manifest.env")
        (target / ".activated").write_text(f"{digest}\n", encoding="utf-8")

    prior = _active(control, config)
    current = Path(prior.active_release_directory)
    _runtime_manifest(
        prior,
        {
            "pastexam-backend": "ghcr.io/example/app:previous-backend@sha256:" + "a" * 64,
            "pastexam-frontend": "ghcr.io/example/app:previous-frontend@sha256:" + "b" * 64,
            "pastexam-nginx": f"nginx:1.29.2@{control.NGINX_DIGEST}",
        },
    )
    prior = replace(
        prior,
        manifest_sha256=control.sha256_file(current / "release-manifest.env"),
        database_revision="c3f8a1d6e9b2",
        previous_active_sha=request.target_sha if rollback else None,
    )
    (current / ".activated").write_text(f"{prior.manifest_sha256}\n", encoding="utf-8")
    calls = []
    controller = control.DeploymentController(
        config,
        dispatch_worker=lambda key, *, rollback=False, finalize_only=False: calls.append(
            (key, rollback, finalize_only)
        ),
    )
    controller.store.seed_active(prior)
    controller.preflight = lambda sha, req: control.verify_candidate(
        config, sha, req, allow_activated=rollback
    )
    monkeypatch.setattr(control, "_live_database_revision", lambda **kw: prior.database_revision)

    def run(command, **kwargs):
        if command[:2] == ["docker", "inspect"]:
            manifest = control.read_env_file(current / "release-manifest.env")
            images = {
                f"pastexam-{name}": manifest[f"{name}_image"]
                for name in ("backend", "frontend", "nginx")
            }
            assert command[2:] == list(images)
            runtime = replace(prior, active_release_directory=str(current))
            body = json.dumps(_runtime_inspect(runtime, images))
            return subprocess.CompletedProcess(command, 0, body, "")
        if command[0] == "curl":
            assert command[-1] in (config.internal_health_url, config.external_health_url)
            return subprocess.CompletedProcess(command, 0, "", "")
        assert command[0] == config.systemctl
        assert command[-1] == f"pastexam-deployment-{rid}.service"
        assert command[1] == "show"
        body = "LoadState=not-found\nActiveState=inactive\n"
        return subprocess.CompletedProcess(command, 0, body, "")

    def cutover(payload, candidate):
        nonlocal current
        assert current != target, "a recovery worker must not repeat cutover"
        current = target
        _fake_engine_success(
            control, controller, payload, candidate, database_revision=prior.database_revision,
            started_at=payload["created_at"], completed_at=control.utc_now(),
        )

    monkeypatch.setattr(control.subprocess, "run", run)
    controller._invoke_engine = cutover
    start = controller.rollback_start if rollback else controller.start
    worker = controller.rollback_worker if rollback else controller.worker
    assert not start(request)["worker_dispatched"]
    assert calls == [(rid, rollback, False)]
    calls.clear()
    terminal = "ROLLED_BACK" if rollback else "ACTIVE"
    fail_at = {
        "receipt": config.receipts_dir / f"{rid}.json",
        "ledger": config.active_ledger,
        "views": config.active_env,
        "request": controller.store._request_path(rid),
    }[location]
    failures = []
    replace_file = os.replace

    def interrupt(src, dst):
        selected = Path(dst) == fail_at and (
            location != "request" or json.loads(Path(src).read_bytes())["state"] == terminal
        )
        if selected or (fault == "storage" and failures):
            failures.append(dst)
            if fault == "storage":
                # Full disk also prevents recording the finalization retry phase.
                raise OSError(errno.ENOSPC, "synthetic storage failure")
            raise control.DeploymentError("synthetic finalization failure")
        return replace_file(src, dst)

    with monkeypatch.context() as storage:
        storage.setattr(os, "replace", interrupt)
        with pytest.raises(control.DeploymentError, match="finalization") as error:
            worker(rid)
    assert failures and failures[0] == fail_at
    row = controller.store.load_request(rid)
    assert row["worker_dispatched"] is True
    assert row["state"] == ("ROLLING_BACK" if rollback else "ACTIVATING")
    if fault == "storage":
        assert "storage failure" in str(error.value)
        assert failures[1:] == [controller.store._request_path(rid)]
        assert row["phase"] == ("rollback-engine" if rollback else "engine")
    else:
        assert row["phase"] == "finalization-retry-required"
        assert row["failure"]["code"] == "finalization-failed"
    assert current == target and controller._engine_evidence_path(rid).is_file()
    controller._invoke_engine = lambda *args: pytest.fail("resume must never repeat cutover")
    return controller, request, prior, calls


@pytest.mark.parametrize("operation", ["activate", "rollback"])
@pytest.mark.parametrize("location", ["receipt", "ledger", "views", "request"])
@pytest.mark.parametrize("fault", ["storage", "handled"])
def test_ordinary_finalization_recovery_via_resume(
    control, config, monkeypatch, operation, location, fault
):
    c, req, old, calls = _ordinary_finalization_failure(
        control, config, monkeypatch, operation, location, fault
    )
    rid = req.request_id
    rollback = operation == "rollback"
    evidence = c._engine_evidence_path(rid).read_bytes()
    receipt = c.config.receipts_dir / f"{rid}.json"
    existing_receipt = receipt.read_bytes() if location != "receipt" else None
    if location in ("receipt", "ledger"):
        assert c.store.load_active() == old
    else:
        assert c.store.load_active().activation_request_id == rid
    c.resume(rid)
    assert calls == [(rid, rollback, True)]
    worker = c.rollback_worker if rollback else c.worker
    result = worker(rid, finalize_only=True)
    assert result["state"] == ("ROLLED_BACK" if rollback else "ACTIVE")
    after = c.store.load_active()
    assert after.activation_request_id == rid and after.active_sha == req.target_sha
    assert after.previous_active_sha == old.active_sha
    assert after.database_revision == old.database_revision
    assert c._engine_evidence_path(rid).read_bytes() == evidence
    assert result["receipt_sha256"] == after.receipt_sha256 == control.sha256_file(receipt)
    if existing_receipt is not None:
        assert receipt.read_bytes() == existing_receipt
    c.store.verify_active_views(after)
    assert c.status()["active"]["active_sha"] == req.target_sha
    assert c.resume(rid) == result
    assert calls == [(rid, rollback, True)]


@pytest.mark.parametrize("operation", ["activate", "rollback"])
@pytest.mark.parametrize("fault", [
    "engine", "target", "schema", "count", "time", "failure", "marker", "symlink",
    "outside", "backup", "receipt", "db", "restart", "duplicate", "health", "newer",
    "phase", "cause", "predecessor", "undispatched", "prepared", "busy",
])
def test_ordinary_resume_rejects_ambiguous_completion(
    control, config, monkeypatch, operation, fault
):
    c, req, old, calls = _ordinary_finalization_failure(
        control, config, monkeypatch, operation, "receipt",
        "handled" if fault == "cause" else "storage",
    )
    rid = req.request_id
    path = c._engine_evidence_path(rid)
    proof = json.loads(path.read_bytes())
    receipt = config.receipts_dir / f"{rid}.json"
    row = c.store.load_request(rid)
    if fault == "engine":
        path.rename(path.with_suffix(".missing"))
    elif fault in {"target", "schema", "count", "time", "outside"}:
        proof.update({
            "target": {"target_sha": old.active_sha},
            "schema": {"schema_version": True},
            "count": {"critical_error_count": False},
            "time": {"started_at": "2000-01-01T00:00:00Z"},
            "outside": {"minio_manifest": str(config.active_env)},
        }[fault])
        control.atomic_write_json(path, proof)
    elif fault == "failure":
        c._engine_failure_evidence_path(rid).write_bytes(b"{}")
    elif fault in {"marker", "symlink", "backup"}:
        item = (Path(proof["minio_manifest"]) if fault == "backup"
                else config.releases_root / req.target_sha / ".activated")
        saved = item.rename(item.with_suffix(".original"))
        if fault != "marker":
            item.symlink_to(saved)
    elif fault == "receipt":
        receipt.write_bytes(b"{}")
    elif fault == "db":
        monkeypatch.setattr(control, "_live_database_revision", lambda **kw: "e" * 12)
    elif fault == "restart":
        c._verify_runtime = lambda _: {"backend": {"restart_count": 1}}
    elif fault == "duplicate":
        inspect = _runtime_inspect

        def duplicate(active, images):
            rows = inspect(active, images)
            return [rows[0], rows[0], rows[2]]

        monkeypatch.setitem(globals(), "_runtime_inspect", duplicate)
    elif fault == "health":
        def unavailable():
            raise control.DeploymentError("health unavailable")

        c._verify_current_health = unavailable
    elif fault == "newer":
        c.store.prepare_request(_request(control, request_id="activation-newer"),
                                previous_active_sha=old.active_sha)
    elif fault == "busy":
        c._worker_is_active = lambda _: True
    else:
        row.update({
            "phase": {"phase": "rollback-engine" if operation == "activate" else "engine"},
            "cause": {"failure": {"code": "unrelated", "message": "no retry"}},
            "predecessor": {"previous_active_sha": "c" * 40},
            "undispatched": {"worker_dispatched": False},
            "prepared": {"state": "PREPARED"},
        }[fault])
        control.atomic_write_json(c.store._request_path(rid), row)
    assert c.resume(rid) == row
    assert not calls and c.store.load_request(rid) == row
    assert c.store.load_active() == old
    c.store.verify_active_views(old)
    if fault == "receipt":
        assert receipt.read_bytes() == b"{}"
    else:
        assert not receipt.exists()


@pytest.mark.parametrize("operation", ["activate", "rollback"])
@pytest.mark.parametrize("change", ["unhealthy", "evidence", "newer", "prepared", "dispatch"])
def test_ordinary_worker_rechecks_without_consuming_retry(
    control, config, monkeypatch, operation, change
):
    c, req, old, calls = _ordinary_finalization_failure(
        control, config, monkeypatch, operation, "receipt", "storage"
    )
    rid = req.request_id
    row = c.store.load_request(rid)
    rollback = operation == "rollback"
    worker = c.rollback_worker if rollback else c.worker
    if change == "dispatch":
        def failed_dispatch(*args, **kwargs):
            raise control.DeploymentError("late dispatch failure")

        c.dispatch_worker = failed_dispatch
        with pytest.raises(control.DeploymentError, match="late dispatch"):
            c.resume(rid)
    else:
        assert c.resume(rid) == row and calls == [(rid, rollback, True)]
        if change == "unhealthy":
            def unavailable():
                assert config.mutation_lock.resolve() in control._HELD_LOCKS
                raise control.DeploymentError("health offline")

            c._verify_current_health = unavailable
        elif change == "evidence":
            c._engine_evidence_path(rid).write_bytes(b"{}")
        elif change == "newer":
            c.store.prepare_request(_request(control, request_id="activation-newer"),
                                    previous_active_sha=old.active_sha)
        else:
            row.update(state="PREPARED", phase="prepared")
            control.atomic_write_json(c.store._request_path(rid), row)
        reason = {"unhealthy": "health offline", "evidence": "unexpected schema",
                  "newer": "newer production", "prepared": "cannot start"}
        with pytest.raises(control.DeploymentError, match=reason[change]):
            worker(rid, finalize_only=True)
    assert c.store.load_request(rid) == row and c.store.load_active() == old
    assert not (config.receipts_dir / f"{rid}.json").exists()
    if change == "unhealthy":
        del c._verify_current_health
        c.resume(rid)
        assert calls == [(rid, rollback, True)] * 2
        assert worker(rid, finalize_only=True)["state"] == ("ROLLED_BACK" if rollback else "ACTIVE")


@pytest.mark.parametrize("operation", ["activate", "rollback"])
@pytest.mark.parametrize("fault", ["absent", "workflow", "renamed", "checksum"])
def test_committed_recovery_requires_matching_receipt_and_workflow(
    control, config, monkeypatch, operation, fault
):
    c, req, _, _ = _ordinary_finalization_failure(
        control, config, monkeypatch, operation, "views", "storage"
    )
    record = c.store.load_active()
    receipt = Path(record.receipt_reference)
    if fault == "absent":
        record = replace(record, receipt_reference=None, receipt_sha256=None)
    elif fault == "workflow":
        record = replace(record, activation_workflow={"run_id": 1234, "run_attempt": 1})
    elif fault == "renamed":
        record = replace(record, receipt_reference=str(receipt.rename(receipt.with_suffix(".other"))))
    else:
        receipt.write_bytes(b"{}")
    control.atomic_write_json(config.active_ledger, control.asdict(record))
    before = c.store.load_request(req.request_id)
    views = config.active_env.read_bytes(), config.active_link.resolve()
    worker = c.rollback_worker if operation == "rollback" else c.worker
    with pytest.raises(control.DeploymentError, match="authority|receipt"):
        worker(req.request_id, finalize_only=True)
    assert c.store.load_request(req.request_id) == before and c.store.load_active() == record
    assert views == (config.active_env.read_bytes(), config.active_link.resolve())


@pytest.mark.parametrize("rollback", [False, True])
@pytest.mark.parametrize("retry", [False, True])
def test_only_recovery_dispatch_carries_internal_finalize_flag(
    control, config, monkeypatch, rollback, retry
):
    rid = "rollback-100" if rollback else "activation-100"
    commands = []

    def capture(command, **kwargs):
        commands.append(command)
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(control.subprocess, "run", capture)
    c = control.DeploymentController(config)
    c._systemd_dispatch(rid, rollback=rollback, finalize_only=retry)
    command, = commands
    assert command[0] == config.systemd_run
    args = command[command.index(str(CONTROL_PATH.resolve())) + 1:]
    parsed = control._parser().parse_args(args)
    assert parsed.command == ("rollback-worker" if rollback else "worker")
    assert parsed.request_id == rid and parsed.finalize_only is retry


@pytest.mark.parametrize("rollback", [False, True])
@pytest.mark.parametrize("late_error", [False, True])
def test_launcher_cannot_overwrite_acknowledged_progress(control, config, rollback, late_error):
    c = control.DeploymentController(config)
    active = _active(control, config)
    c.store.seed_active(active)
    req = replace(_request(control), operation="rollback" if rollback else "activate")
    c.store.prepare_request(req, previous_active_sha=active.active_sha)
    state = "ROLLING_BACK" if rollback else "ACTIVATING"
    progress = []

    def dispatched(rid, **kwargs):
        assert kwargs.get("rollback", False) is rollback
        with control.MutationLock(config.mutation_lock):
            c.store.mark_worker_dispatched(rid)
            progress.append(c.store.transition(rid, state, phase="worker-started"))
        c.store._write_request = lambda *_: pytest.fail("stale launcher write")
        if late_error:
            raise control.DeploymentError("launcher exited late")

    c.dispatch_worker = dispatched
    if late_error:
        with pytest.raises(control.DeploymentError, match="launcher exited late"):
            c._dispatch_initial(req)
    else:
        assert c._dispatch_initial(req) == progress[0]
    assert c.store.load_request(req.request_id) == progress[0]
