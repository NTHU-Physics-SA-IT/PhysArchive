"""Exercise the writer with a real local Git tree and synthetic CI and host inputs."""

from __future__ import annotations

import gzip
import json
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "ci")]
try:
    import build_deployment_evidence as writer
    import deployment_evidence as proof
    import test_deployment_evidence as fixtures
    import verify_deployment_evidence as reader
finally:
    del sys.path[:2]


class BuildProofTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sha = proof._git("rev-parse", "HEAD").decode().strip()
        cls.tree = proof.source_tree(cls.sha)
        cls.initial = proof._git("-c", "tar.umask=0022", "archive", "--format=tar", cls.sha)
        cls.package = fixtures.package(cls.sha, cls.tree, initial=cls.initial)
        cls.expected = fixtures.original(cls.sha, cls.tree, cls.package)

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.inputs = self.root / "candidate"
        self.inputs.mkdir()
        self.archive = self.inputs / "candidate.tar.gz"
        self.archive.write_bytes(self.package)
        for name in (proof.RECEIPT, proof.AUTHORITY):
            (self.inputs / name).write_bytes(self.expected[name])
        self.output = self.root / "proof.zip"
        self.identity = proof.Identity(self.sha, 123, 1)
        self.ci = json.loads(self.expected["ci-evidence.json"])
        self.workflow = json.loads(self.expected["workflow-evidence.json"])

    def build(self):
        return writer.build_proof(directory=self.inputs, destination=self.output,
                                  identity=self.identity, ci_evidence=self.ci,
                                  workflow_evidence=self.workflow)

    def reject(self):
        with self.assertRaises(proof.EvidenceError):
            self.build()
        self.assertEqual(list(self.root.iterdir()), [self.inputs])

    def test_preserves_exact_members_reproducibly_and_excludes_unrelated_files(self):
        (self.inputs / "unrelated.env").write_text("unused")
        checksum = self.build()
        self.assertEqual(stat.S_IMODE(self.output.stat().st_mode), 0o600)
        self.assertEqual(checksum, proof.digest(self.output.read_bytes()))
        files = proof.read_bundle(self.output, checksum)
        self.assertEqual(set(files), reader.ORIGINAL)
        self.assertEqual(files.pop("SHA256SUMS"), fixtures.inventory({
            n: proof.digest(self.expected[n]) for n in sorted(self.expected)
        }))
        self.assertEqual(files, self.expected)
        self.assertEqual(self.archive.read_bytes(), self.package)
        result = reader.verify_original(self.output, checksum, self.archive, self.identity)
        self.assertIs(result["original_archive_verified"], True)
        self.output = self.root / "second.zip"
        self.assertEqual(self.build(), checksum)

    def test_never_overwrites_an_existing_path(self):
        self.output.write_bytes(b"previous")
        with self.assertRaises(proof.EvidenceError):
            self.build()
        self.assertEqual(self.output.read_bytes(), b"previous")
        self.output = self.root / "link.zip"
        self.output.symlink_to(self.archive)
        with self.assertRaises(proof.EvidenceError):
            self.build()
        self.assertTrue(self.output.is_symlink())
        self.assertEqual(self.archive.read_bytes(), self.package)

    def test_missing_and_symlink_inputs(self):
        for path in (self.inputs / proof.RECEIPT, self.inputs / proof.AUTHORITY, self.archive):
            with self.subTest(name=path.name):
                other = path.with_suffix(".saved")
                path.rename(other)
                self.reject()
                path.symlink_to(other)
                self.reject()
                path.unlink()
                other.rename(path)

    def test_modified_and_invalid_archives_even_with_matching_receipts(self):
        self.archive.write_bytes(self.package[:-1])
        self.reject()
        for case, package in (
            ("additional gzip stream", self.package + gzip.compress(b"")),
            ("wrong source marker", fixtures.package("c" * 40, self.tree, initial=self.initial)),
        ):
            with self.subTest(case=case):
                self.archive.write_bytes(package)
                receipt = fixtures.original(self.sha, self.tree, package)[proof.RECEIPT]
                (self.inputs / proof.RECEIPT).write_bytes(receipt)
                self.reject()

    def test_rejects_unbound_manifest_or_different_preparation(self):
        receipt = json.loads(self.expected[proof.RECEIPT])
        for key, value in (
            ("workflow_run_id", 124), ("workflow_run_attempt", 2),
            ("source_ci_run_attempt", True), ("release_manifest_sha256", "0" * 64),
        ):
            with self.subTest(key=key):
                (self.inputs / proof.RECEIPT).write_bytes(fixtures.encode(receipt | {key: value}))
                self.reject()

    def test_rejects_changed_authority(self):
        authority = self.expected[proof.AUTHORITY].replace(fixtures.FRONT.encode(),
                                                           fixtures.BACK.encode())
        (self.inputs / proof.AUTHORITY).write_bytes(authority)
        self.reject()

    def test_only_completed_exact_full_run_and_approved_workflows(self):
        for record, changes in (
            (self.ci, {"status": "in_progress"}),
            (self.ci, {"jobs": dict.fromkeys(fixtures.JOBS[:-1], "success")}),
            (self.ci, {"jobs": self.ci["jobs"] | {"CI Gate": "failed"}}),
            (self.ci, {"source_ci_run_attempt": 2}),
            (self.workflow, {"workflow_revision": "0" * 40}),
            (self.workflow, {"notes": "forbidden"}),
        ):
            with self.subTest(changes=changes), patch.dict(record, changes):
                self.reject()

    def test_failed_readback_cannot_publish_or_leave_a_partial_proof(self):
        with patch.object(writer, "verify_original", side_effect=proof.EvidenceError("fail")):
            self.reject()


if __name__ == "__main__":
    unittest.main()
