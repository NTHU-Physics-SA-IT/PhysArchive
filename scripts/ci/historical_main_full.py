"""Check a selected historical attempt against GitHub. This grants no rollback authority."""
from __future__ import annotations

from http.client import HTTPException

from classify_ci_mode import (
    APPROVED_WORKFLOW_ID, APPROVED_WORKFLOW_PATH, ClassificationFailure, GitHubActionsAPI,
)
from deployment_evidence import EvidenceError, Identity, match, require
from deployment_run_evidence import REPOSITORY, check_run, records


class _CompletePages(GitHubActionsAPI):
    """Reuse the trusted client's transport and pagination, requiring totals even for zero."""

    def __init__(self, api: GitHubActionsAPI):
        self.api_url = api.api_url
        self.repository = api.repository
        self._client = api

    def _get(self, url: str) -> tuple[dict, str]:
        payload, link = self._client._get(url)
        require(type(payload) is dict and type(payload.get("total_count")) is int
                and payload["total_count"] >= 0 and type(link) is str,
                "Historical evidence page has no reliable total.")
        return payload, link


def _unique_source(pages: _CompletePages, identity: Identity) -> dict:
    matches = []
    seen = set()
    for run in pages.workflow_runs(identity.sha, event="push"):
        match(run, {"head_sha": identity.sha, "event": "push"}, "historical push")
        run_id, workflow = run.get("id"), run.get("workflow_id")
        path, branch = run.get("path"), run.get("head_branch")
        require(type(run_id) is int and run_id > 0 and run_id not in seen
                and type(workflow) is int and workflow > 0
                and type(path) is str and path and type(branch) is str and branch,
                "Malformed or duplicate historical run.")
        seen.add(run_id)
        require((path == APPROVED_WORKFLOW_PATH) == (workflow == APPROVED_WORKFLOW_ID),
                "Conflicting historical workflow identity.")
        if workflow == APPROVED_WORKFLOW_ID and branch == "main":
            matches.append(run)
    # The fixed historical targets have exactly one run each. Do not select
    # among multiple pushes, including an unresolved second run.
    require(len(matches) == 1, "Expected one historical Main Full run.")
    check_run(matches[0], identity)
    return matches[0]


def verify_main_full(api: GitHubActionsAPI, identity: Identity) -> None:
    """Require complete, affirmative REST evidence. No downloads or automatic fallback."""
    require(type(identity) is Identity and identity.attempt == 1,
            "Expected the first historical source attempt.")
    require(api.api_url == "https://api.github.com" and api.repository == REPOSITORY,
            "Unexpected historical GitHub source.")
    pages = _CompletePages(api)
    try:
        listed = _unique_source(pages, identity)
        jobs = pages.run_attempt_jobs(identity.run, identity.attempt)
        require(all(job.get("conclusion") in ("success", "skipped") for job in jobs),
                "Unexpected historical job conclusion.")
        # Only a complete, empty inventory qualifies for this narrow exception.
        # Expired, partial, unexpected or ambiguous references need separate review.
        require(pages.run_artifacts(identity.run) == [], "Historical artifacts still listed.")
        latest = api.workflow_run(identity.run)
        _, workflow = records(run=latest, jobs=jobs, identity=identity)
        for run in (listed, latest):
            commit = run.get("head_commit")
            require(type(commit) is dict, "Missing historical Git commit.")
            match(commit, {"id": identity.sha, "tree_id": workflow["tree_sha"]}, "historical tree")
    except EvidenceError:
        raise
    except (ClassificationFailure, HTTPException, OSError, KeyError, TypeError, ValueError):
        raise EvidenceError("Historical GitHub evidence unavailable or malformed.") from None
