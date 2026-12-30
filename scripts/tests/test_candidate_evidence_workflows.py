"""Automatic evidence uses separate OIDC identities. No private Actions artifacts."""

import os
from pathlib import Path
import re
import subprocess

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github/workflows"


def workflow(name):
    return yaml.load((WORKFLOWS / name).read_bytes(), Loader=yaml.BaseLoader)


def check_oidc(step, name):
    assert re.fullmatch(r"aws-actions/configure-aws-credentials@[a-f0-9]{40}", step["uses"])
    config = step["with"]
    assert config["role-to-assume"] == "${{ vars.PHYSARCHIVE_EVIDENCE_" + name + "ROLE_ARN }}"
    assert config["output-env-credentials"] == "false"
    assert config["output-credentials"] == "true"
    assert config["role-duration-seconds"] == "900"
    assert config["aws-region"] == "ap-east-2"
    assert "steps.store.outputs.owner" in config["allowed-account-ids"]


def test_exact_runner_source_staged_privately_before_ssh():
    job = workflow("deploy.yml")["jobs"]["prepare"]
    steps = job["steps"]
    by_name = {s["name"]: s for s in steps}
    privacy = by_name["Require private staging for automatic preparation"]
    package = by_name["Package candidate checkout"]
    guard = by_name["Check v1 archive limits and Git contents before SSH"]
    writer = next(s for s in steps if s.get("id") == "writer")
    stage = by_name["Retain original candidate archive"]
    ssh = by_name["Configure candidate-only SSH authority"]
    send = by_name["Upload through fixed candidate entrypoint"]
    ordered = [privacy, package, guard, writer, stage, ssh, send]
    assert sorted(ordered, key=steps.index) == ordered
    assert privacy["if"] == guard["if"] == writer["if"] == stage["if"]
    assert "github.event_name == 'push'" in stage["if"]
    assert "deployment_s3.py check" in privacy["run"]
    check_oidc(writer, "SOURCE_")
    assert "deployment_s3.py stage-source" in stage["run"]
    assert stage["env"]["PACKAGE_SHA256"] == guard["env"]["PACKAGE_SHA256"]
    assert 'output_archive="$RUNNER_TEMP/candidate-source/candidate.tar.gz"' in package["run"]
    assert '<"$RUNNER_TEMP/candidate-source/candidate.tar.gz"' in send["run"]
    assert 'sha256sum' in send["run"] and "SOURCE_ARCHIVE_SHA256" in send["run"]
    receipt = by_name["Upload durable candidate receipt"]
    assert receipt["with"]["name"] == "production-candidate-receipt-${{ inputs.release_sha }}"
    assert [s for s in steps if "upload-artifact@" in s.get("uses", "")] == [receipt]
    assert workflow("main.yml")["jobs"]["prepare_production_candidate"]["permissions"] == {
        "contents": "read", "id-token": "write",
    }
    assert workflow("prepare-production-candidate.yml")["jobs"]["prepare"]["permissions"] == {
        "contents": "read",
    }


@pytest.mark.parametrize("changed", ["", "SOURCE_CI_RUN_ID", "SOURCE_CI_RUN_ATTEMPT",
                                    "RELEASE_SHA", "GITHUB_REF", "PHYSARCHIVE_EVIDENCE_BUCKET"])
def test_private_guard(changed, tmp_path):
    steps = workflow("deploy.yml")["jobs"]["prepare"]["steps"]
    guard = next(s for s in steps if s["name"] == "Require private staging for automatic preparation")
    env = dict(PATH=os.environ["PATH"], GITHUB_REF="refs/heads/main", GITHUB_REF_PROTECTED="true",
               GITHUB_REPOSITORY="NTHU-Physics-SA-IT/PhysArchive", GITHUB_REPOSITORY_ID="1271339534",
               GITHUB_RUN_ID="123", GITHUB_RUN_ATTEMPT="2", GITHUB_SHA="a"*40,
               SOURCE_CI_RUN_ID="123", SOURCE_CI_RUN_ATTEMPT="2", RELEASE_SHA="a"*40,
               GITHUB_OUTPUT=str(tmp_path/"result"), GITHUB_EVENT_NAME="push",
               PHYSARCHIVE_EVIDENCE_BUCKET="physarchive-evidence-test-123456789012-ap-east-2")
    for key, role in [("SOURCE_", "SourceWriter"), ("", "Writer"), ("VERIFIER_", "Verifier")]:
        env[f"PHYSARCHIVE_EVIDENCE_{key}ROLE_ARN"] = (
            f"arn:aws:iam::123456789012:role/PhysArchiveEvidence{role}")
    if changed:
        env[changed] = "wrong"
    result = subprocess.run(["/bin/bash", "-c", guard["run"]], cwd=ROOT, env=env, capture_output=True)
    assert (result.returncode == 0) is (not changed)


def test_separate_completed_main_reader_has_no_production_credentials():
    wrapper = workflow("archive-deployment-evidence.yml")
    assert wrapper["on"] == {"workflow_run": {"workflows": ["CI/CD Pipeline"],
                                             "branches": ["main"], "types": ["completed"]}}
    assert wrapper["name"] == "Archive deployment evidence"
    assert set(wrapper["jobs"]) == {"archive"}
    caller = wrapper["jobs"]["archive"]
    assert caller["uses"] == "./.github/workflows/publish-deployment-evidence.yml"
    publication = workflow("publish-deployment-evidence.yml")
    assert set(publication["on"]) == {"workflow_call"}
    assert publication["permissions"] == caller["permissions"] == {
        "contents": "read", "actions": "read", "id-token": "write",
    }
    job = publication["jobs"]["publish"]
    assert "environment" not in job and "secrets" not in caller
    assert job["if"] == caller["if"]
    for guard in ("event_name == 'workflow_run'", "workflow_run.event == 'push'",
                  "workflow_run.conclusion == 'success'", "workflow_run.head_branch == 'main'",
                  "workflow_run.head_repository.id == github.event.repository.id",
                  "workflow_run.workflow_id == 299724871", "repository.id == 1271339534"):
        assert guard in job["if"]
    checkout, preflight, verifier, writer, builder = job["steps"]
    assert checkout["with"]["ref"] == "${{ github.sha }}"
    assert checkout["with"]["persist-credentials"] == "false"
    assert checkout["with"]["fetch-depth"] == "0"
    assert "deployment_s3.py check" in preflight["run"]
    check_oidc(verifier, "VERIFIER_")
    check_oidc(writer, "")
    assert "archive_deployment_evidence.py" in builder["run"]
    assert "workflow_run.run_attempt" in builder["env"]["SOURCE_ATTEMPT"]
    assert "workflow_run.id" in builder["env"]["SOURCE_RUN"]
    assert "workflow_run.head_sha" in builder["env"]["SOURCE_SHA"]
    assert "secrets." not in str(job) and "upload-artifact" not in str(job)
    assert "ssh " not in str(job) and "workflow_dispatch" not in str(job)
