"""Exercise the offline rollback checks with synthetic Main Full evidence."""

import subprocess
import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "ci")]
try:
    import deployment_evidence as ev
    import rollback_evidence as rollback
    import simulate_archived_rollback as simulation
    import test_deployment_evidence as fixture
    from deployment_git_snapshot import pack_commit
finally:
    del sys.path[:2]


class RollbackEvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        sha = ev._git("rev-parse", "HEAD").decode().strip()
        cls.identity = ev.Identity(sha, 123, 1)
        cls.tree = ev.source_tree(sha)
        base = ev._git("-c", "tar.umask=0022", "archive", "--format=tar", sha)
        package = fixture.package(sha, cls.tree, initial=base)
        cls.members = fixture.original(sha, cls.tree, package)
        with tempfile.TemporaryDirectory() as folder:
            proof = Path(folder) / "proof.zip"
            pin = fixture.write_bundle(proof, cls.members)
            cls.objects = {
                "candidate.tar.gz": package,
                "proof.zip": proof.read_bytes(),
                "proof.zip.sha256": fixture.inventory({"proof.zip": pin}),
                "commit.pack": pack_commit(sha),
            }

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / "evidence"
        self.root.mkdir(mode=0o700)
        for name, content in self.objects.items():
            (self.root / name).write_bytes(content)
        self.proof_pin = ev.digest(self.objects["proof.zip"])
        self.refresh_inventory()

    def refresh_inventory(self):
        inventory = fixture.inventory({
            name: ev.digest((self.root / name).read_bytes()) for name in self.objects
        })
        (self.root / "SHA256SUMS").write_bytes(inventory)
        self.inventory_pin = ev.digest(inventory)

    def load(self, **changes):
        # The pack must suffice even when the original checkout is unavailable.
        with patch.object(ev, "ROOT", self.root.parent):
            return rollback.load_original(
                self.root, replace(self.identity, **changes),
                proof_sha256=self.proof_pin, inventory_sha256=self.inventory_pin,
            )

    def test_original_binds_both_digests_and_images(self):
        result = self.load()
        self.assertEqual(result.identity, self.identity)
        self.assertEqual(result.proof_sha256, self.proof_pin)
        self.assertEqual(result.inventory_sha256, self.inventory_pin)
        self.assertEqual(result.tree_sha, self.tree.tree_sha)
        self.assertEqual(result.tracked_files, len(self.tree.hashes))
        self.assertEqual(result.manifest_sha256, ev.digest(self.members[ev.MANIFEST]))
        self.assertEqual(result.candidate_receipt_sha256, ev.digest(self.members[ev.RECEIPT]))
        self.assertEqual(result.image_digests, {
            "frontend": fixture.FRONT, "backend": fixture.BACK, "nginx": fixture.NGINX,
        })

    def test_wrong_commit_run_or_attempt(self):
        for change in ({"sha": "0" * 40}, {"run": 124}, {"attempt": 2}):
            with self.subTest(change=change), self.assertRaises(ev.EvidenceError):
                self.load(**change)

    def test_sidecar_cannot_replace_independent_proof_pin(self):
        self.proof_pin = "0" * 64
        with self.assertRaises(ev.EvidenceError):
            self.load()

    def test_inventory_requires_an_independent_pin(self):
        self.inventory_pin = "0" * 64
        with self.assertRaises(ev.EvidenceError):
            self.load()

    def test_missing_object(self):
        (self.root / "commit.pack").unlink()
        with self.assertRaises(ev.EvidenceError):
            self.load()

    def test_extra_object(self):
        (self.root / "unlisted").write_bytes(b"extra")
        with self.assertRaises(ev.EvidenceError):
            self.load()

    def test_external_symlink_even_with_matching_bytes(self):
        proof = self.root / "proof.zip"
        external = proof.rename(self.root.parent / "external.zip")
        proof.symlink_to(external)
        with self.assertRaises(ev.EvidenceError):
            self.load()

    def test_reordered_inventory_even_with_matching_pin(self):
        path = self.root / "SHA256SUMS"
        content = b"".join(reversed(path.read_bytes().splitlines(keepends=True)))
        path.write_bytes(content)
        self.inventory_pin = ev.digest(content)
        with self.assertRaises(ev.EvidenceError):
            self.load()

    def test_wrong_sidecar_covered_by_updated_inventory(self):
        (self.root / "proof.zip.sha256").write_bytes(fixture.inventory({"proof.zip": "0" * 64}))
        self.refresh_inventory()
        with self.assertRaises(ev.EvidenceError):
            self.load()

    def test_replaced_package_covered_by_updated_inventory(self):
        (self.root / "candidate.tar.gz").write_bytes(fixture.package(fixture.SHA, fixture.TREE))
        self.refresh_inventory()
        with self.assertRaises(ev.EvidenceError):
            self.load()

    def test_truncated_pack_covered_by_updated_inventory(self):
        (self.root / "commit.pack").write_bytes(self.objects["commit.pack"][:-1])
        self.refresh_inventory()
        with self.assertRaises(ev.EvidenceError):
            self.load()

    def replace_member(self, name, document):
        self.proof_pin = fixture.write_bundle(
            self.root / "proof.zip", self.members | {name: fixture.encode(document)}
        )
        (self.root / "proof.zip.sha256").write_bytes(
            fixture.inventory({"proof.zip": self.proof_pin})
        )
        self.refresh_inventory()

    def test_failed_ci_gate_even_with_matching_checksums(self):
        ci = ev.document(self.members["ci-evidence.json"])
        ci["jobs"]["CI Gate"] = "failure"
        self.replace_member("ci-evidence.json", ci)
        with self.assertRaises(ev.EvidenceError):
            self.load()

    def test_reconstruction_never_becomes_an_original_via_rehashing(self):
        source = ev.document(self.members["provenance.json"])
        self.replace_member("provenance.json", source | {"kind": "reconstructed"})
        with self.assertRaises(ev.EvidenceError):
            self.load()

    def test_rollback_validator_must_agree_with_the_original_proof(self):
        validate = rollback.validate_activation_authority

        def disagree(*args, **kwargs):
            values = validate(*args, **kwargs)
            return values | {"release_manifest_sha256": "0" * 64}

        with patch.object(rollback, "validate_activation_authority", side_effect=disagree) as check:
            with self.assertRaises(ev.EvidenceError):
                self.load()
            check.assert_called_once()

    def ledger(self):
        return {
            "schema_version": 1, "active_sha": "1" * 40,
            "previous_active_sha": self.identity.sha, "database_revision": "123456789abc",
        }

    def preflight(self):
        return {
            "schema_version": 1, "target_sha": self.identity.sha, "outcome": "rollback-eligible",
            "current_active_sha": "1" * 40, "database_revision": "123456789abc",
            "manifest_sha256": ev.digest(self.members[ev.MANIFEST]),
            "candidate_receipt_sha256": ev.digest(self.members[ev.RECEIPT]),
        }

    def test_only_the_ledger_previous_is_eligible(self):
        binding, ledger = self.load(), self.ledger()
        self.assertIsNone(rollback.check_previous(binding, ledger))
        for change in (
            {"previous_active_sha": "2" * 40}, {"active_sha": self.identity.sha},
            {"previous_active_sha": None}, {"active_sha": "short"}, {"database_revision": ""},
            {"schema_version": 2}, {"schema_version": True},
        ):
            with self.subTest(change=change), self.assertRaises(ev.EvidenceError):
                rollback.check_previous(binding, ledger | change)

    def activation(self):
        candidate = ev.document(self.members[ev.RECEIPT])
        manifest = ev.digest(self.members[ev.MANIFEST])
        return (manifest + "\n").encode(), {
            "schema_version": 1, "kind": "production-activation", "outcome": "active",
            "target_sha": self.identity.sha, "resulting_active_sha": self.identity.sha,
            "source_ci_run_id": 123, "source_ci_run_attempt": 1,
            "candidate_receipt_sha256": ev.digest(self.members[ev.RECEIPT]),
            "release_manifest_sha256": manifest, "image_digests": candidate["image_digests"],
            "database_revision_before": "123456789abc", "database_revision_after": "123456789abc",
            "migration_risk_class": 0, "health_outcome": "green", "critical_error_count": 0,
            "restart_stability": "stable", "github_environment": "production",
            "request_id": "activation-456", "activation_workflow_run_id": 456,
            "activation_workflow_run_attempt": 1, "observation_snapshots": 3,
        }

    def test_retained_requires_both_activation_marker_and_activation_receipt(self):
        binding, ledger = self.load(), self.ledger()
        marker, activation = self.activation()
        self.assertIsNone(rollback.check_retained(binding, ledger, marker, activation))
        for invalid in (None, b"", marker.rstrip(), b"0" * 64 + b"\n"):
            with self.subTest(marker=invalid), self.assertRaises(ev.EvidenceError):
                rollback.check_retained(binding, ledger, invalid, activation)
        with self.assertRaises(ev.EvidenceError):
            rollback.check_retained(binding, ledger, marker, None)
        with self.assertRaises(ev.EvidenceError):
            rollback.check_retained(binding, ledger, marker, ev.document(self.members[ev.RECEIPT]))

    def test_retained_rechecks_previous_and_database_revision(self):
        binding, ledger = self.load(), self.ledger()
        marker, activation = self.activation()
        for change in ({"previous_active_sha": "3" * 40}, {"database_revision": "123456789abd"}):
            with self.subTest(change=change), self.assertRaises(ev.EvidenceError):
                rollback.check_retained(binding, ledger | change, marker, activation)

    def test_retained_rejects_inconsistent_or_missing_activation_fields(self):
        binding, ledger = self.load(), self.ledger()
        marker, activation = self.activation()
        for key, bad in (
            ("kind", "production-candidate-preparation"), ("outcome", "verified"),
            ("target_sha", "2" * 40), ("resulting_active_sha", "3" * 40),
            ("source_ci_run_id", 456), ("source_ci_run_attempt", 2),
            ("candidate_receipt_sha256", "0" * 64), ("release_manifest_sha256", "0" * 64),
            ("image_digests", activation["image_digests"] | {"backend": fixture.FRONT}),
            ("database_revision_before", "123456789abd"), ("database_revision_after", "123456789abd"),
            ("migration_risk_class", 1), ("health_outcome", "red"),
            ("critical_error_count", 1), ("restart_stability", "unstable"),
        ):
            with self.subTest(mismatch=key), self.assertRaises(ev.EvidenceError):
                rollback.check_retained(binding, ledger, marker, activation | {key: bad})
            with self.subTest(missing=key), self.assertRaises(ev.EvidenceError):
                partial = {k: v for k, v in activation.items() if k != key}
                rollback.check_retained(binding, ledger, marker, partial)

    def test_preflight_requires_target_outcome_and_both_host_digests(self):
        binding, report = self.load(), self.preflight()
        self.assertIsNone(rollback.check_preflight(binding, report))
        for key, bad in (("target_sha", "2" * 40), ("outcome", "eligible"),
                         ("manifest_sha256", "0" * 64), ("candidate_receipt_sha256", "0" * 64)):
            with self.subTest(mismatch=key), self.assertRaises(ev.EvidenceError):
                rollback.check_preflight(binding, report | {key: bad})
            with self.subTest(missing=key), self.assertRaises(ev.EvidenceError):
                rollback.check_preflight(binding, {k: v for k, v in report.items() if k != key})

    def test_preflight_must_still_match_the_current_ledger(self):
        binding, report, ledger = self.load(), self.preflight(), self.ledger()
        self.assertIsNone(rollback.check_preflight(binding, report, ledger=ledger))
        for key, bad in (("current_active_sha", "3" * 40), ("database_revision", "123456789abd")):
            with self.subTest(mismatch=key), self.assertRaises(ev.EvidenceError):
                rollback.check_preflight(binding, report | {key: bad}, ledger=ledger)
            with self.subTest(missing=key), self.assertRaises(ev.EvidenceError):
                partial = {k: v for k, v in report.items() if k != key}
                rollback.check_preflight(binding, partial, ledger=ledger)
        with self.assertRaises(ev.EvidenceError):
            rollback.check_preflight(binding, report, ledger=ledger | {"previous_active_sha": None})

    def snapshot(self, binding, *, target_change=None, active_change=None, request_change=None):
        marker, previous = self.activation()
        ledger = self.ledger()
        prefix = f"opt/pastexam-releases/{binding.identity.sha}/"
        host = {prefix + name: data for name, data in binding.release_metadata.items()}
        host[prefix + ".activated"] = marker
        previous.update(previous_active_sha="2" * 40, completed_at=fixture.STAMP)
        current = previous | {
            "target_sha": ledger["active_sha"], "resulting_active_sha": ledger["active_sha"],
            "activation_workflow_run_id": 789, "previous_active_sha": self.identity.sha,
            "request_id": "activation-789", "source_ci_run_id": 700,
            "release_manifest_sha256": "3" * 64, "candidate_receipt_sha256": "4" * 64,
        }
        previous.update(target_change or {})
        current.update(active_change or {})
        base = simulation.HOST_ROOT
        for entry in (previous, current):
            rid = entry["request_id"]
            raw = fixture.encode(entry)
            host[base + "receipts/" + rid + ".json"] = raw
            request = {key: entry[key] for key in (
                "request_id", "target_sha", "previous_active_sha", "source_ci_run_id",
                "source_ci_run_attempt",
            )}
            request.update(schema_version=1, operation="activate", state="ACTIVE", phase="finalized",
                           failure=None, receipt_sha256=ev.digest(raw),
                           workflow_run_id=entry["activation_workflow_run_id"], workflow_run_attempt=1)
            if entry is previous:
                request.update(request_change or {})
            host[base + "requests/" + rid + ".json"] = fixture.encode(request)
        ledger.update(activation_request_id="activation-789", activated_at=fixture.STAMP,
                      activation_workflow={"run_id": 789, "run_attempt": 1},
                      manifest_sha256=current["release_manifest_sha256"],
                      receipt_sha256=ev.digest(fixture.encode(current)))
        host[base + "active.json"] = fixture.encode(ledger)
        path = self.root.parent/"host.zip"
        return path, fixture.write_bundle(path, host)

    def test_captured_branch_checks_both_deployments_and_rejects_simulation(self):
        b = self.load()
        view = simulation.compare_snapshot(b, *self.snapshot(b))
        self.assertEqual(view["result"], "historical-snapshot-match-only")
        for change in (
            {"active_change": {"outcome": "failed"}},
            {"active_change": {"activation_workflow_run_attempt": 2}},
            {"target_change": {"simulation_only": True}},
            {"target_change": {"github_environment": "production-candidate"}},
            {"target_change": {"activation_workflow_run_id": 999}},
            {"request_change": {"receipt_sha256": "0"*64}},
            {"request_change": {"phase": "in-progress"}},
        ):
            with self.subTest(change=change), self.assertRaises(ev.EvidenceError):
                simulation.compare_snapshot(b, *self.snapshot(b, **change))

    def run_cli(self, *extra):
        return subprocess.run([
            sys.executable, "-I", "-B", "-S", str(HERE/"simulate_archived_rollback.py"),
            "--directory", str(self.root), "--target-sha", self.identity.sha,
            "--source-ci-run-id", "123", "--source-ci-run-attempt", "1",
            "--proof-sha256", self.proof_pin, "--inventory-sha256", self.inventory_pin, *extra,
        ], capture_output=True, timeout=60, stdin=subprocess.DEVNULL)

    def test_capture_cli_has_no_synthetic_fallback_or_approval(self):
        path, pin = self.snapshot(self.load())
        args = ["--host-snapshot", str(path), "--snapshot-sha256", pin]
        success = self.run_cli(*args)
        self.assertEqual(success.returncode, 0, success.stderr)
        result = ev.document(success.stdout)
        self.assertEqual(result["result"], "historical-snapshot-match-only")
        self.assertFalse(result["review_matched"])
        self.assertEqual(result["review_mode"], "unreviewed-pins")
        for flag in ("rollback_performed", "online_checks_performed", "deployment_authorized",
                     "rollback_authorized"):
            self.assertIs(result[flag], False)
        for flags in (args[:-1]+["0"*64], args+["--synthetic-previous-db", "123456789abc"],
                      args + ["--target-sha", self.identity.sha], args[:2], []):
            with self.subTest(flags=flags):
                failed = self.run_cli(*flags)
                self.assertNotEqual(failed.returncode, 0)
                self.assertEqual(failed.stdout, b"")

    def fixture_head(self):
        # Derive the fixture revision from HEAD, without importing any migration.
        test_release = self.root.parent / "fixture"
        test_release.mkdir()
        (test_release / ev.LIST).write_bytes(self.members[ev.LIST])
        for name, oid in self.tree.objects.items():
            if name.startswith("backend/alembic/versions/") and name.endswith(".py"):
                path = test_release / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(ev._git("cat-file", "blob", oid))
        control = simulation.load_controller()
        head, _ = control._candidate_migration_graph(test_release)
        return head

    def test_reviewed_controller_cli_with_disposable_signers(self):
        outcome = subprocess.run([
            sys.executable, "-I", "-B", "-S", str(HERE / "rehearse_review.py"),
            "--directory", str(self.root), "--target-sha", self.identity.sha,
            "--source-ci-run-id", str(self.identity.run), "--source-ci-run-attempt", "1",
            "--proof-sha256", self.proof_pin, "--inventory-sha256", self.inventory_pin,
            "--synthetic-previous-db", self.fixture_head(),
        ], capture_output=True, stdin=subprocess.DEVNULL, timeout=240)
        self.assertEqual(outcome.returncode, 0, outcome.stderr)
        report = ev.document(outcome.stdout)
        self.assertTrue(report["temporary_keys_and_history_removed"])
        self.assertEqual(report["last_test_action"], "revoke")
        self.assertEqual(report["signed_test_events"], 3)
        result = report["simulation_before_revocation"]
        self.assertEqual(result["review_mode"], "offline-test")
        self.assertIs(result["review_matched"], True)
        self.assertIs(result["production_approved"], False)

    def test_controller_cli_uses_synthetic_ledger_only_and_rejects_a_wrong_revision(self):
        head = self.fixture_head()
        good = self.run_cli("--synthetic-previous-db", head)
        self.assertEqual(good.returncode, 0, good.stderr)
        result = ev.document(good.stdout)
        self.assertEqual(result["result"], "synthetic-previous-only")
        self.assertEqual(result["states"], ["PREPARED", "ROLLING_BACK", "ROLLED_BACK"])
        for key in ("db_mismatch_rejected", "db_drift_rejected", "replay_idempotent",
                    "temporary_state_removed", "failed_ledger_unchanged", "simulated_receipt_matched"):
            self.assertIs(result[key], True)
        for key in ("deployment_authorized", "rollback_authorized", "rollback_performed"):
            self.assertIs(result[key], False)
        wrong = self.run_cli("--synthetic-previous-db", "0"*12 if head != "0"*12 else "1"*12)
        self.assertEqual(wrong.returncode, 1)
        self.assertIn(b"migration head differs", wrong.stderr)
        self.assertEqual(wrong.stdout, b"")


if __name__ == "__main__":
    unittest.main()
