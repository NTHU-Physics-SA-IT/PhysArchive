from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
JOBS = ("migration-safety", "backend", "frontend-e2e-family")
LOCAL = "quay.io/minio/minio:RELEASE.2025-09-07T16-13-09Z"
MIRROR = (
    "ghcr.io/nthu-physics-sa-it/pastexam@"
    "sha256:a1a8bd4ac40ad7881a245bab97323e18f971e4d4cba2c2007ec1bedd21cbaba2"
)


def load(path: str) -> dict:
    return yaml.load((ROOT / path).read_text(encoding="utf-8"), Loader=yaml.BaseLoader)


def test_minio_consumers_use_the_same_pinned_image_before_checkout() -> None:
    workflow = load(".github/workflows/test.yml")
    jobs = workflow["jobs"]
    step = jobs["migration-safety"]["steps"][0]
    assert "run" in step and "if" not in step
    assert step["env"] == {"GHCR_TOKEN": "${{ github.token }}"}
    for name in JOBS:
        job = jobs[name]
        assert job["permissions"] == {"contents": "read", "packages": "read"}
        assert job["steps"][0] == step
        assert job["steps"][1]["with"]["persist-credentials"] == "false"
    compose = load("docker/docker-compose.dev.yml")["services"]
    for service in ("minio", "minio-init"):
        assert compose[service]["image"] == LOCAL
        assert compose[service].get("pull_policy", "missing") == "missing"
    assert LOCAL in (ROOT / "scripts/run-minio-least-privilege-contract.sh").read_text()


@pytest.mark.parametrize("failure", ["", "login", "pull", "platform", "tag"])
def test_minio_pull_fails_closed_and_clears_credentials(
    tmp_path: Path, failure: str
) -> None:
    jobs = load(".github/workflows/test.yml")["jobs"]
    command = jobs["migration-safety"]["steps"][0]["run"]
    docker = tmp_path / "docker"
    docker.write_text(
        """#!/usr/bin/env bash
set -eu
echo "$*" >> "$RUNNER_TEMP/calls"
[[ "$DOCKER_CONFIG" == "$RUNNER_TEMP"/* ]]
if [[ "$1" == login ]]; then
  [[ "$(cat)" == test-token ]]
  touch "$DOCKER_CONFIG/config.json"
fi
[[ "$1" != "$FAILURE" ]] || exit 42
if [[ "$1" == image ]]; then
  if [[ "$FAILURE" == platform ]]; then echo linux/arm64; else echo linux/amd64; fi
fi
""",
        encoding="utf-8",
    )
    docker.chmod(0o700)
    result = subprocess.run(
        ["bash", "-eo", "pipefail", "-c", command],
        env={
            "PATH": f"{tmp_path}:{os.environ['PATH']}",
            "RUNNER_TEMP": str(tmp_path),
            "GITHUB_ACTOR": "ci-user",
            "GHCR_TOKEN": "test-token",
            "FAILURE": failure,
        },
        capture_output=True,
        text=True,
    )
    calls = (tmp_path / "calls").read_text().splitlines()
    assert (result.returncode == 0) == (not failure)
    assert "test-token" not in result.stdout + result.stderr + str(calls)
    assert not list(tmp_path.rglob("config.json"))
    if failure != "login":
        assert calls[1] == f"pull --platform linux/amd64 {MIRROR}"
    tagged = [call for call in calls if call.startswith("tag ")]
    assert tagged == ([f"tag {MIRROR} {LOCAL}"] if failure in ("", "tag") else [])
