"""Synthetic REST pages and a local Git tree. No tokens, network or artifact downloads."""
from __future__ import annotations

import sys
from http.client import IncompleteRead
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ci"))
try:
    import classify_ci_mode as api
    import deployment_evidence as ev
    import deployment_run_evidence as evidence
    from historical_main_full import verify_main_full
finally:
    sys.path.pop(0)


@pytest.fixture(scope="module")
def identity():
    return ev.Identity(ev._git("rev-parse", "HEAD").decode().strip(), 123, 1)


class Pages(api.GitHubActionsAPI):
    """Keep the real client's URL construction, pagination and result validation."""

    def __init__(self, identity):
        super().__init__(api_url="https://api.github.com", repository=evidence.REPOSITORY,
                         token="unused")
        self.sha = identity.sha
        repo = {"id": evidence.EXPECTED_REPOSITORY_ID, "full_name": self.repository}
        tree = ev._git("rev-parse", self.sha + "^{tree}").decode().strip()
        self.run = dict(id=123, run_attempt=1, head_sha=self.sha, event="push", head_branch="main",
                        status="completed", conclusion="success", workflow_id=api.APPROVED_WORKFLOW_ID,
                        path=api.APPROVED_WORKFLOW_PATH, repository=repo, head_repository=repo,
                        head_commit={"id": self.sha, "tree_id": tree})
        self.runs = [dict(self.run)]
        self.jobs = [
            dict(id=i, name=name, run_id=123, run_attempt=1, head_sha=self.sha,
                 status="completed", conclusion="success")
            for i, name in enumerate(sorted(evidence.JOBS), 1)
        ]
        self.artifacts = []
        self.bad_page = None
        self.calls = []

    def _get(self, url):
        parsed = urlsplit(url)
        route = parsed.path.removeprefix(f"/repos/{self.repository}/actions/runs")
        self.calls.append(route)
        if route == "/123":
            return self.run, ""
        key, items = {
            "": ("workflow_runs", self.runs),
            "/123/attempts/1/jobs": ("jobs", self.jobs),
            "/123/artifacts": ("artifacts", self.artifacts),
        }[route]
        query = parse_qs(parsed.query)
        if not route:
            assert query["event"] == ["push"] and query["head_sha"] == [self.sha]
        if self.bad_page and self.bad_page[0] == key:
            value = self.bad_page[1]
            if value == "denied":
                raise api.ClassificationFailure("sensitive upstream error")
            return ({key: items} if value is None else {key: items, "total_count": value}), ""
        if len(items) > 1 and "page" not in query:
            return {key: items[:1], "total_count": len(items)}, f'<{url}&page=2>; rel="next"'
        return {key: items[1:] if "page" in query else items, "total_count": len(items)}, ""

    def artifact_archive(self, *args, **kwargs):
        pytest.fail("An absence check must never download artifacts.")


@pytest.fixture
def client(identity):
    return Pages(identity)


def test_exact_main_full_with_other_workflow_and_conditional_jobs(client, identity):
    assert len(client.jobs) == 18
    client.runs.insert(0, dict(client.run, id=321, path=".github/workflows/other.yml", workflow_id=2))
    client.jobs.append(dict(client.jobs[0], id=432, name="Optional step", conclusion="skipped"))
    assert verify_main_full(client, identity) is None
    assert client.calls.count("") >= 2
    assert client.calls.count("/123/attempts/1/jobs") == 2
    assert "/123/artifacts" in client.calls
    assert client.calls.index("/123/artifacts") < len(client.calls) - 1


@pytest.mark.parametrize("collection", ["workflow_runs", "jobs", "artifacts"])
@pytest.mark.parametrize("value", [None, False, 100, "0", "denied"])
def test_no_partial_or_unavailable_pages(client, identity, collection, value):
    client.bad_page = (collection, value)
    with pytest.raises(ev.EvidenceError) as error:
        verify_main_full(client, identity)
    assert "sensitive" not in str(error.value)


@pytest.mark.parametrize("field,value", [("api_url", "https://example.com"), ("repository", "fork/repo")])
def test_wrong_github_source_stops_before_transport(client, identity, field, value):
    setattr(client, field, value)
    with pytest.raises(ev.EvidenceError):
        verify_main_full(client, identity)
    assert not client.calls


def test_incomplete_http_body_never_confirms_absence(client, identity, monkeypatch):
    get = client._get

    def interrupted(url):
        if "/artifacts?" in url:
            raise IncompleteRead(b"sensitive upstream data")
        return get(url)

    monkeypatch.setattr(client, "_get", interrupted)
    with pytest.raises(ev.EvidenceError) as error:
        verify_main_full(client, identity)
    assert "sensitive" not in str(error.value)


@pytest.mark.parametrize("change", [
    {"id": 12}, {"run_attempt": 2}, {"run_attempt": True}, {"head_branch": "feature"},
    {"head_sha": "0" * 40}, {"path": "other.yml"}, {"workflow_id": 42},
    {"event": "workflow_dispatch"}, {"status": "in_progress"}, {"conclusion": "failure"},
    {"head_repository": {}}, {"repository": {}}, {"head_commit": None},
    {"head_commit": {"id": "a" * 40, "tree_id": "b" * 40}},
])
@pytest.mark.parametrize("which", ["listing", "latest"])
def test_independent_run_and_listing_must_agree(client, identity, change, which):
    (client.run if which == "latest" else client.runs[0]).update(change)
    with pytest.raises(ev.EvidenceError):
        verify_main_full(client, identity)


def test_refuse_missing_duplicate_or_ambiguous_main(client, identity):
    for runs in ([], [client.run] * 2, [client.run, dict(client.run, id=456)],
                 [client.run, dict(client.run, id=456, status="queued")],
                 [client.run, dict(client.run, id=456, workflow_id=111)]):
        client.runs = runs
        with pytest.raises(ev.EvidenceError):
            verify_main_full(client, identity)


def test_new_attempt_cannot_replace_first(client, identity):
    client.run["run_attempt"] = client.runs[0]["run_attempt"] = 2
    with pytest.raises(ev.EvidenceError):
        verify_main_full(client, ev.Identity(identity.sha, identity.run, 2))
    assert not client.calls


@pytest.mark.parametrize("change", [
    {"conclusion": "failure"}, {"conclusion": "skipped"}, {"run_attempt": 2},
    {"head_sha": "a" * 40}, {"status": "queued"}, {"id": 1},
])
def test_all_job_pages_are_bound_to_the_attempt(client, identity, change):
    client.jobs[-1].update(change)
    with pytest.raises(ev.EvidenceError):
        verify_main_full(client, identity)


def test_incomplete_job_set_is_not_full(client, identity):
    client.jobs.pop()
    with pytest.raises(ev.EvidenceError):
        verify_main_full(client, identity)


@pytest.mark.parametrize("result", [None, "failure", "cancelled"])
def test_unknown_or_failed_extra_job_stops_review(client, identity, result):
    client.jobs.append(dict(client.jobs[0], id=432, name="Other job", conclusion=result))
    with pytest.raises(ev.EvidenceError):
        verify_main_full(client, identity)


def test_tree_must_match_the_real_commit(client, identity):
    client.run["head_commit"] = client.runs[0]["head_commit"] = {
        "id": identity.sha, "tree_id": "0" * 40,
    }
    with pytest.raises(ev.EvidenceError):
        verify_main_full(client, identity)


@pytest.mark.parametrize("kind", ["production-image-authority", "production-candidate-receipt"])
@pytest.mark.parametrize("expired", [False, True])
def test_a_single_reference_even_expired_is_not_absence(client, identity, kind, expired):
    client.artifacts = [{"name": f"{kind}-{identity.sha}", "expired": expired, "id": 7}]
    with pytest.raises(ev.EvidenceError):
        verify_main_full(client, identity)


def test_ambiguous_artifacts_never_trigger_reconstruction(client, identity):
    client.artifacts = [{}, {"name": "unknown"}]
    with pytest.raises(ev.EvidenceError):
        verify_main_full(client, identity)
