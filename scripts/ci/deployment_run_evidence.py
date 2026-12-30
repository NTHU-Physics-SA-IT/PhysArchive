"""Project a completed Main Full attempt into the two v1 records offline."""

from __future__ import annotations

import subprocess

from classify_ci_mode import APPROVED_WORKFLOW_ID, APPROVED_WORKFLOW_PATH
from deployment_evidence import EvidenceError, Identity, match, require, source_tree
from trusted_governance_gate import EXPECTED_REPOSITORY_ID
from verify_deployment_evidence import JOBS, PREPARATION, REPOSITORY


def _check_jobs(jobs: list[dict], identity: Identity) -> None:
    require(type(jobs) is list, "Expected the complete attempt job list.")
    names: set[str] = set()
    ids: set[int] = set()
    for job in jobs:
        require(type(job) is dict, "Malformed source job.")
        name, job_id = job.get("name"), job.get("id")
        require(
            isinstance(name, str) and name and name == name.strip() and name not in names
            and type(job_id) is int and job_id > 0 and job_id not in ids,
            "Missing or ambiguous job identity.",
        )
        names.add(name)
        ids.add(job_id)
        match(job, {
            "run_id": identity.run,
            "run_attempt": identity.attempt,
            "head_sha": identity.sha,
            "status": "completed",
        }, "source job attempt")
        if name in JOBS:
            require(job.get("conclusion") == "success", "Required job did not succeed.")
    require(JOBS <= names, "Missing required Main Full job.")


def check_run(run: dict, identity: Identity) -> None:
    """Bind the API response to the expected successful push, before reading artifacts."""
    require(type(run) is dict, "Malformed source run.")
    match(run, {
        "id": identity.run, "run_attempt": identity.attempt, "head_sha": identity.sha,
        "event": "push", "head_branch": "main", "status": "completed", "conclusion": "success",
        "workflow_id": APPROVED_WORKFLOW_ID, "path": APPROVED_WORKFLOW_PATH,
    }, "source workflow attempt")
    for field in ("repository", "head_repository"):
        repository = run.get(field)
        require(type(repository) is dict, "Missing source repository.")
        match(repository, {"id": EXPECTED_REPOSITORY_ID, "full_name": REPOSITORY},
              "source repository")


def records(*, run: dict, jobs: list[dict], identity: Identity) -> tuple[dict, dict]:
    """Validate one REST attempt and all its job pages before dropping extra fields.

    The caller authenticates the attempt, fetches every page and supplies the
    independently expected identity. No job logs or caller-provided hashes
    are copied into the proof.
    """
    check_run(run, identity)
    _check_jobs(jobs, identity)
    try:
        tree = source_tree(identity.sha)
    except (OSError, subprocess.SubprocessError):
        raise EvidenceError("Source commit or Git objects unavailable.") from None
    require(
        {APPROVED_WORKFLOW_PATH, PREPARATION} <= tree.objects.keys(),
        "Missing required workflow at source commit.",
    )
    # Some REST responses also carry a nested commit. Reject contradictions.
    commit = run.get("head_commit")
    if commit is not None:
        require(type(commit) is dict, "Malformed head commit.")
        match(commit, {"id": identity.sha}, "head commit")
        if "tree_id" in commit:
            match(commit, {"tree_id": tree.tree_sha}, "head commit tree")

    source = {
        "schema_version": 1, "repository": REPOSITORY,
        "source_sha": identity.sha, "tree_sha": tree.tree_sha,
        "source_ci_run_id": identity.run, "source_ci_run_attempt": identity.attempt,
    }
    ci = {
        **source, "event": "push", "ref": "refs/heads/main", "mode": "full",
        "status": "completed", "conclusion": "success",
        "jobs": {name: "success" for name in sorted(JOBS)},
    }
    workflow = {
        **source, "workflow_id": APPROVED_WORKFLOW_ID,
        "workflow_path": APPROVED_WORKFLOW_PATH,
        "workflow_revision": tree.objects[APPROVED_WORKFLOW_PATH],
        "workflow_sha256": tree.hashes[APPROVED_WORKFLOW_PATH],
        "preparation_path": PREPARATION, "preparation_sha256": tree.hashes[PREPARATION],
    }
    return ci, workflow
