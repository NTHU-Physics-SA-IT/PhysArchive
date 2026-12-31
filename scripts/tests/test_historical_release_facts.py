"""Offline comparisons of synthetic, receipt-bound reproductions. No private inputs."""

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "ci")]
try:
    import deployment_evidence as ev
    import historical_release_facts as facts
    import historical_rollback as history
    import test_deployment_evidence as fixture
finally:
    del sys.path[:2]


class HistoricalReleaseFactsTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.directory = self.root / "input"
        self.directory.mkdir()
        self.current, self.previous = self.root / "a", self.root / "b"
        self.host = {}
        self.subject = {"database_revision": "d" * 12}
        self.expected = {}
        for identity, path in ((history.ACTIVE, self.current), (history.TARGET, self.previous)):
            sha = identity.sha
            role, activation, _ = history.CAPTURE[sha]
            request = f"activation-{activation}"
            package = fixture.package(sha, fixture.TREE)
            path.write_bytes(package)
            members = fixture.original(sha, fixture.TREE, package)
            prefix = f"opt/pastexam-releases/{sha}/"
            for name in (ev.SOURCE, ev.LIST, ev.MANIFEST):
                self.host[prefix + name] = members[name]
            receipt = ev.document(members[ev.RECEIPT])
            receipt.update(source_ci_run_id=identity.run, workflow_run_id=identity.run)
            raw = fixture.encode(receipt)
            self.host[prefix + ev.RECEIPT] = raw
            activation_bytes = fixture.encode({"request_id": request})
            self.host[history.HOST_ROOT + f"receipts/{request}.json"] = activation_bytes
            self.subject[role + "_candidate_sha256"] = ev.digest(raw)
            self.subject[role + "_receipt_sha256"] = ev.digest(activation_bytes)
            self.expected[sha] = {
                "target_sha": sha, "source_ci_run_id": identity.run, "source_ci_run_attempt": 1,
                "database_revision": "d" * 12, "manifest_sha256": ev.digest(members[ev.MANIFEST]),
                "candidate_receipt_sha256": ev.digest(raw), "package_sha256": ev.digest(package),
                "image_digests": {"frontend": fixture.FRONT, "backend": fixture.BACK, "nginx": fixture.NGINX},
                "activation_request_id": request, "activation_receipt_sha256": ev.digest(activation_bytes),
                "original_archive_verified": False, "original_ci_artifacts_available": False,
            }
        (self.directory / "historical-ci.json").write_bytes(b"synthetic observations")
        (self.directory / "recovery.zip").write_bytes(b"synthetic reconstruction")
        self.snapshot = self.directory / "snapshot.zip"
        fixture.write_bundle(self.snapshot, self.host)
        self.pins = {p.name: ev.digest(p.read_bytes()) for p in self.directory.iterdir()}
        expected = self.pins | {sha + ".tar.gz": data["package_sha256"] for sha, data in self.expected.items()}
        for data in self.expected.values():
            data["evidence_sha256"] = ev.digest(fixture.encode(expected))

    def build(self):
        # Stub the already-tested historical capture and local Git. Exercise
        # the real ZIP reader and bounded archive verifier on both packages.
        pair = history.HistoricalPair(history.TARGET, fixture.encode(self.subject))
        with patch.object(facts, "PINS", self.pins), patch.object(
            history, "load_pair", return_value=pair
        ) as load, patch.object(facts, "source_tree", return_value=fixture.TREE):
            result = facts.build_facts(self.directory, self.current, self.previous)
            load.assert_called_once()
            self.assertEqual(load.call_args.args[1:], (history.TARGET, self.pins["historical-ci.json"]))
            return result

    def test_exact_projection_and_common_commitment(self):
        self.assertEqual(self.build(), self.expected)

    def test_unverified_capture_never_produces_facts(self):
        with self.assertRaises(ev.EvidenceError):
            facts.build_facts(self.directory, self.current, self.previous)

    def test_wrong_or_extra_input(self):
        for key in self.pins:
            path = self.directory / key
            initial = path.read_bytes()
            path.write_bytes(initial + b"!")
            with self.subTest(key=key), self.assertRaises(ev.EvidenceError):
                self.build()
            path.write_bytes(initial)
        (self.directory / "extra").write_bytes(b"!")
        with self.assertRaises(ev.EvidenceError):
            self.build()

    def test_swapped_packages(self):
        self.current, self.previous = self.previous, self.current
        with self.assertRaises(ev.EvidenceError):
            self.build()

    def test_truncated_or_missing_package_refuses_entire_pair(self):
        for path in (self.current, self.previous):
            raw = path.read_bytes()
            path.write_bytes(raw[:-1])
            with self.subTest(path=path.name), self.assertRaises(ev.EvidenceError):
                self.build()
            path.write_bytes(raw)
        self.previous.unlink()
        with self.assertRaises(ev.EvidenceError):
            self.build()

    def test_reject_linked_sources_with_matching_contents(self):
        for path in (self.directory / "recovery.zip", self.current, self.previous):
            alias = self.root / "alias"
            alias.hardlink_to(path)
            with self.subTest(kind="hardlink", path=path.name), self.assertRaises(ev.EvidenceError):
                self.build()
            path.unlink()
            path.symlink_to(alias)
            with self.subTest(kind="symlink", path=path.name), self.assertRaises(ev.EvidenceError):
                self.build()
            path.unlink()
            alias.rename(path)

    def test_reject_mismatched_candidate_and_activation_bindings(self):
        for key in self.subject.keys() - {"database_revision"}:
            initial = self.subject[key]
            self.subject[key] = "0" * 64
            with self.subTest(key=key), self.assertRaises(ev.EvidenceError):
                self.build()
            self.subject[key] = initial

    def test_invalid_archive_even_if_digest_is_rebound(self):
        sha = history.ACTIVE.sha
        self.current.write_bytes(fixture.package(sha, fixture.TREE, mode=0o777))
        name = f"opt/pastexam-releases/{sha}/" + ev.RECEIPT
        receipt = ev.document(self.host[name])
        receipt["package_sha256"] = ev.digest(self.current.read_bytes())
        self.host[name] = fixture.encode(receipt)
        self.subject["current_candidate_sha256"] = ev.digest(self.host[name])
        self.pins["snapshot.zip"] = fixture.write_bundle(self.snapshot, self.host)
        with self.assertRaises(ev.EvidenceError):
            self.build()

    def test_cli_failure_has_no_partial_facts_or_private_paths(self):
        result = subprocess.run(
            [sys.executable, "-I", "-B", "-S", facts.__file__, self.directory, self.current, self.previous],
            capture_output=True, timeout=10, text=True,
        )
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, "")
        self.assertNotIn(str(self.root), result.stderr)
        self.assertNotIn("Traceback", result.stderr)
