"""Test the v1 projection with synthetic REST data and local Git objects."""

from __future__ import annotations

import hashlib
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

CI = Path(__file__).resolve().parents[1] / "ci"
sys.path.insert(0, str(CI))
try:
    import deployment_evidence as ev
    import deployment_run_evidence as writer
finally:
    sys.path.pop(0)

MAIN = ".github/workflows/main.yml"
PREP = ".github/workflows/deploy.yml"
REPO = {"id": 1271339534, "full_name": "NTHU-Physics-SA-IT/PhysArchive"}


class RunEvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sha = ev._git("rev-parse", "--verify", "HEAD").decode().strip()
        cls.tree = ev._git("rev-parse", cls.sha + "^{tree}").decode().strip()

    def setUp(self):
        self.identity = ev.Identity(self.sha, 101, 1)
        self.attempt = {
            "id": 101, "run_attempt": 1, "status": "completed", "conclusion": "success",
            "event": "push", "head_branch": "main", "head_sha": self.sha,
            "repository": REPO, "head_repository": REPO,
            "workflow_id": 299724871, "path": MAIN,
            "head_commit": {"id": self.sha, "tree_id": self.tree, "message": "private input"},
        }
        self.jobs = [
            {"id": i, "name": name, "run_id": 101, "run_attempt": 1, "head_sha": self.sha,
             "status": "completed", "conclusion": "success", "steps": ["private input"]}
            for i, name in enumerate(sorted(writer.JOBS), 1)
        ]

    def project(self, run=None, jobs=None):
        return writer.records(
            run=self.attempt if run is None else run,
            jobs=self.jobs if jobs is None else jobs,
            identity=self.identity,
        )

    def test_exact_records_with_extra_jobs_and_no_raw_api_data(self):
        extra = [
            dict(self.jobs[0], id=401, name="release / release"),
            dict(self.jobs[0], id=402, name="Docs-only gate", conclusion="skipped"),
        ]
        ci, workflow = self.project(jobs=extra + self.jobs[::-1])
        source = {
            "schema_version": 1, "repository": REPO["full_name"], "source_sha": self.sha,
            "tree_sha": self.tree, "source_ci_run_id": 101, "source_ci_run_attempt": 1,
        }
        self.assertEqual(len(writer.JOBS), 18)
        self.assertIn("Prepare immutable production candidate / prepare", ci["jobs"])
        self.assertEqual(ci, {
            **source, "event": "push", "ref": "refs/heads/main", "mode": "full",
            "status": "completed", "conclusion": "success",
            "jobs": dict.fromkeys(writer.JOBS, "success"),
        })
        main = ev._git("cat-file", "blob", f"{self.sha}:{MAIN}")
        preparation = ev._git("cat-file", "blob", f"{self.sha}:{PREP}")
        self.assertEqual(workflow, {
            **source, "workflow_id": 299724871, "workflow_path": MAIN,
            "workflow_revision": ev._git("rev-parse", f"{self.sha}:{MAIN}").decode().strip(),
            "workflow_sha256": hashlib.sha256(main).hexdigest(),
            "preparation_path": PREP,
            "preparation_sha256": hashlib.sha256(preparation).hexdigest(),
        })

    def test_wrong_run_or_manual_preparation(self):
        changes = [
            ("id", 100), ("run_attempt", 2), ("run_attempt", True),
            ("head_sha", "0" * 40), ("event", "workflow_dispatch"), ("event", "pull_request"),
            ("head_branch", "other"), ("workflow_id", 42),
            ("path", ".github/workflows/prepare-production-candidate.yml"),
            ("status", "in_progress"), ("conclusion", "cancelled"),
            ("head_commit", {"id": "0" * 40}),
            ("head_commit", {"id": self.sha, "tree_id": "0" * 40}),
        ]
        for key, value in changes:
            with self.subTest(key=key, value=value), self.assertRaises(ev.EvidenceError):
                self.project(run=self.attempt | {key: value})

    def test_missing_or_foreign_repository(self):
        for field in ("head_repository", "repository"):
            for value in (None, {}, dict(REPO, id=1), dict(REPO, full_name="other/PhysArchive")):
                with self.subTest(field=field, value=value), self.assertRaises(ev.EvidenceError):
                    self.project(run=self.attempt | {field: value})

    def test_all_required_jobs_must_be_present_and_unique(self):
        for i, job in enumerate(self.jobs):
            with self.subTest(missing=job["name"]), self.assertRaises(ev.EvidenceError):
                self.project(jobs=self.jobs[:i] + self.jobs[i + 1:])
            with self.subTest(duplicate=job["name"]), self.assertRaises(ev.EvidenceError):
                self.project(jobs=self.jobs + [dict(job, id=999)])

    def test_incomplete_failed_mixed_or_ambiguous_job(self):
        first, *others = self.jobs
        for key, value in (
            ("name", ""), ("name", None), ("id", others[0]["id"]), ("id", True),
            ("id", 0), ("run_id", 102), ("run_attempt", 2), ("run_attempt", True),
            ("head_sha", "1" * 40), ("status", "queued"), ("conclusion", "skipped"),
            ("conclusion", "failure"), ("conclusion", None),
        ):
            with self.subTest(key=key, value=value), self.assertRaises(ev.EvidenceError):
                self.project(jobs=[first | {key: value}] + others)
        for key in ("id", "name", "run_id", "run_attempt", "head_sha", "status", "conclusion"):
            with self.subTest(absent=key), self.assertRaises(ev.EvidenceError):
                self.project(jobs=[{k: v for k, v in first.items() if k != key}] + others)
        with self.assertRaises(ev.EvidenceError):
            self.project(jobs=self.jobs + [dict(first, id=401, name="extra", run_id=102)])

    def test_workflow_must_exist_in_the_source_tree(self):
        empty = ev.SourceTree(self.tree, {}, {}, {})
        with patch.object(writer, "source_tree", return_value=empty) as lookup:
            with self.assertRaises(ev.EvidenceError):
                self.project()
            lookup.assert_called_once_with(self.sha)

    def test_missing_commit_cannot_fall_back_to_checkout(self):
        missing = subprocess.CalledProcessError(1, "git")
        with patch.object(writer, "source_tree", side_effect=missing) as lookup:
            with self.assertRaisesRegex(ev.EvidenceError, "Git objects unavailable"):
                self.project()
            lookup.assert_called_once_with(self.sha)
