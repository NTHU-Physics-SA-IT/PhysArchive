"""Offline review state machine with disposable OpenSSH identities and synthetic evidence."""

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
    import deployment_review as rev
    import historical_rollback as historical
    import test_deployment_evidence as fixture
    from evidence_store import EvidenceStore
    from rollback_evidence import Binding
finally:
    del sys.path[:2]


INTAKE = "intake-a"
REVIEWER = "review-b"
START = 1_800_000_000


class DeploymentReviewTests(unittest.TestCase):
    @classmethod
    def keygen(cls, *args, data=b""):
        return subprocess.run(
            ["/usr/bin/ssh-keygen", *args], cwd=cls.keys, env={}, input=data,
            timeout=10, capture_output=True, check=True,
        ).stdout

    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.keys = Path(tmp.name)
        cls.signers = {}
        for signer, role in ((INTAKE, "intake"), (REVIEWER, "reviewer")):
            cls.keygen("-q", "-t", "ed25519", "-C", "", "-N", "", "-f", signer)
            public = (cls.keys / (signer + ".pub")).read_text().strip()
            cls.signers[signer] = {"role": role, "key": public}

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.clock = self.enterContext(patch.object(rev, "now", return_value=START))
        self.data = {
            "schema_version": 1, "scope": "offline-test",
            "repository": "NTHU-Physics-SA-IT/PhysArchive", "signers": self.signers,
        }
        self.path = self.root / "policy.json"
        self.policy = self.load_policy(self.data)
        self.store = EvidenceStore.create(self.root / "index")
        self.review = rev.ReviewIndex(self.store, self.policy)
        self.identity = ev.Identity(fixture.SHA, 123, 1)
        members = fixture.original(fixture.SHA, fixture.TREE, b"fixture")
        self.binding = Binding(
            identity=self.identity, proof_sha256=ev.digest(b"test proof"),
            inventory_sha256=ev.digest(b"test inventory"), tree_sha=fixture.TREE.tree_sha,
            manifest_sha256=ev.digest(members[ev.MANIFEST]),
            candidate_receipt_sha256=ev.digest(members[ev.RECEIPT]),
            tracked_files=len(fixture.TREE.hashes),
            image_digests=ev.document(members[ev.RECEIPT])["image_digests"],
            release_metadata={k: members[k] for k in ev.CANDIDATE - {ev.AUTHORITY}},
        )

    def load_policy(self, obj):
        raw = rev.encode(obj)
        self.path.write_bytes(raw)
        self.path.chmod(0o600)
        return rev.Policy.load(self.path, ev.digest(raw))

    def sign(self, message, key):
        return self.keygen("-Y", "sign", "-f", key, "-n", "physarchive-offline-review-v1",
                           data=message)

    def record(self, head, action):
        signer = INTAKE if action in ("submit", "resubmit") else REVIEWER
        binding = self.binding if action in ("submit", "resubmit", "approve", "renew") else None
        raw = self.review.draft(head, self.identity, action, signer, binding=binding)
        return self.review.append(head, raw, self.sign(raw, signer), binding=binding)

    def signed_approval(self, head):
        raw = self.review.draft(head, self.identity, "approve", REVIEWER, binding=self.binding)
        return raw, self.sign(raw, REVIEWER)

    def test_policy_must_be_pinned_and_preserve_independence(self):
        with self.assertRaises(ev.EvidenceError):
            rev.Policy.load(self.path, "0" * 64)
        same_key = self.signers[INTAKE] | {"role": "reviewer"}
        for change in (
            {"scope": "production"}, {"repository": "another/project"}, {"schema_version": True},
            {"extra": "unapproved"}, {"signers": {INTAKE: self.signers[INTAKE]}},
            {"signers": self.signers | {REVIEWER: same_key}},
            {"signers": self.signers | {INTAKE: self.signers[INTAKE] | {"role": "runtime"}}},
        ):
            with self.subTest(fields=list(change)), self.assertRaises(ev.EvidenceError):
                self.load_policy(self.data | change)

    def test_approval_is_for_one_precise_original(self):
        head = self.record(rev.EMPTY, "submit")
        with self.assertRaises(ev.EvidenceError):
            self.review.approved(head, self.identity)
        head = self.record(head, "approve")
        readback = rev.ReviewIndex(EvidenceStore(self.store.root), self.policy)
        audit = readback.audit(head)
        for field in ("deployment_authorized", "rollback_authorized", "online_checks_performed",
                      "production_approved"):
            self.assertIs(audit[field], False)
        result = readback.approved(head, self.identity)
        self.assertEqual(result["proof_sha256"], self.binding.proof_sha256)
        self.assertEqual(result["inventory_sha256"], self.binding.inventory_sha256)
        for change in ({"sha": "0" * 40}, {"run": 124}, {"attempt": 2}):
            with self.subTest(change=change), self.assertRaises(ev.EvidenceError):
                readback.approved(head, replace(self.identity, **change))

    def test_reviewer_cannot_submit_and_intake_cannot_review(self):
        with self.assertRaises(ev.EvidenceError):
            self.review.draft(rev.EMPTY, self.identity, "submit", REVIEWER, binding=self.binding)
        head = self.record(rev.EMPTY, "submit")
        for action, signer in (("approve", INTAKE), ("approve", "unknown"),
                               ("reject", INTAKE), ("submit", INTAKE), ("revoke", REVIEWER)):
            with self.subTest(action=action, signer=signer), self.assertRaises(ev.EvidenceError):
                binding = self.binding if action in ("submit", "approve") else None
                self.review.draft(head, self.identity, action, signer, binding=binding)
        approved = self.record(head, "approve")
        with self.assertRaises(ev.EvidenceError):
            self.review.draft(approved, self.identity, "revoke", INTAKE)

    def test_submitted_data_and_reviewed_data_must_match(self):
        with self.assertRaises(ev.EvidenceError):
            self.review.draft(rev.EMPTY, self.identity, "submit", INTAKE)
        head = self.record(rev.EMPTY, "submit")
        for key in ("inventory_sha256", "proof_sha256",
                    "candidate_receipt_sha256", "manifest_sha256"):
            with self.subTest(field=key), self.assertRaises(ev.EvidenceError):
                other = replace(self.binding, **{key: "f" * 64})
                self.review.draft(head, self.identity, "approve", REVIEWER, binding=other)
        raw, sig = self.signed_approval(head)
        for b in (None, replace(self.binding, proof_sha256="b" * 64)):
            with self.assertRaises(ev.EvidenceError):
                self.review.append(head, raw, sig, binding=b)
        self.assertEqual(len(list(self.store.entries())), 1)

    def test_wrong_signature_or_modified_message_cannot_append(self):
        head = self.record(rev.EMPTY, "submit")
        raw, sig = self.signed_approval(head)
        for message, signature in (
            (raw, self.sign(raw, INTAKE)), (raw, b""), (raw + b" ", sig),
            (raw + b" ", self.sign(raw + b" ", REVIEWER)),
        ):
            with self.assertRaises(ev.EvidenceError):
                self.review.append(head, message, signature, binding=self.binding)
        self.assertEqual(len(list(self.store.entries())), 1)
        with self.assertRaises(ev.EvidenceError):
            self.review.approved(head, self.identity)

    def test_unconfirmed_head_and_replay_do_not_advance_history(self):
        raw = self.review.draft(rev.EMPTY, self.identity, "submit", INTAKE, binding=self.binding)
        sig = self.sign(raw, INTAKE)
        head = self.review.append(rev.EMPTY, raw, sig, binding=self.binding)
        for previous in (rev.EMPTY, head):
            with self.assertRaises(ev.EvidenceError):
                self.review.append(previous, raw, sig, binding=self.binding)
        for unexpected in (rev.EMPTY, "1" * 64):
            with self.assertRaises(ev.EvidenceError):
                self.review.audit(unexpected)
        self.assertEqual(len(list(self.store.entries())), 1)

    def test_intermediate_bytes_are_checked_even_when_latest_record_is_intact(self):
        head = self.record(self.record(rev.EMPTY, "submit"), "approve")
        first, last = self.store.entries()
        other = EvidenceStore.create(self.root / "changed")
        other.append(1, first.rstrip(b"\n") + b" \n")
        other.append(2, last)
        with self.assertRaises(ev.EvidenceError):
            rev.ReviewIndex(other, self.policy).approved(head, self.identity)

    def test_signed_draft_cannot_be_applied_in_the_past_or_after_timeout(self):
        raw = self.review.draft(rev.EMPTY, self.identity, "submit", INTAKE, binding=self.binding)
        sig = self.sign(raw, INTAKE)
        for offset in (-1, 901):
            self.clock.return_value = START + offset
            with self.subTest(offset=offset), self.assertRaises(ev.EvidenceError):
                self.review.append(rev.EMPTY, raw, sig, binding=self.binding)
        self.assertEqual(list(self.store.entries()), [])

    def test_expired_intake_cannot_be_approved(self):
        head = self.record(rev.EMPTY, "submit")
        self.clock.return_value = START + 86399
        raw, sig = self.signed_approval(head)
        self.clock.return_value = START + 86400
        with self.assertRaises(ev.EvidenceError):
            self.review.draft(head, self.identity, "approve", REVIEWER, binding=self.binding)
        with self.assertRaises(ev.EvidenceError):
            self.review.append(head, raw, sig, binding=self.binding)
        self.assertEqual(len(list(self.store.entries())), 1)

    def test_verify_completion_cannot_cross_either_deadline_or_reverse_time(self):
        head = self.record(rev.EMPTY, "submit")
        real_verify = rev.verify_signature
        for issued, start, finish in ((0, 899, 900), (86399, 86399, 86400), (0, 4, 3)):
            self.clock.return_value = START + issued
            raw, sig = self.signed_approval(head)
            self.clock.return_value = START + start

            def advance(signer, key, data, signature):
                real_verify(signer, key, data, signature)
                if data == raw:
                    self.clock.return_value = START + finish

            with self.subTest(completion=finish), patch.object(rev, "verify_signature", advance):
                with self.assertRaises(ev.EvidenceError):
                    self.review.append(head, raw, sig, binding=self.binding)
            self.assertEqual(len(list(self.store.entries())), 1)

    def test_only_intake_can_resubmit_an_expired_unchanged_original(self):
        with self.assertRaises(ev.EvidenceError):
            self.record(rev.EMPTY, "resubmit")
        head = self.record(rev.EMPTY, "submit")
        other = replace(self.binding, proof_sha256="c" * 64)
        for _ in range(2):
            self.clock.return_value += 86399
            with self.assertRaises(ev.EvidenceError):
                self.record(head, "resubmit")
            self.clock.return_value += 1
            with self.assertRaises(ev.EvidenceError):
                self.record(head, "approve")
            for signer, binding in ((REVIEWER, self.binding), (INTAKE, other), (INTAKE, None)):
                with self.assertRaises(ev.EvidenceError):
                    self.review.draft(head, self.identity, "resubmit", signer, binding=binding)
            raw = self.review.draft(head, self.identity, "resubmit", INTAKE, binding=self.binding)
            sig = self.sign(raw, INTAKE)
            with self.assertRaises(ev.EvidenceError):
                self.review.append(head, raw, sig, binding=other)
            head = self.review.append(head, raw, sig, binding=self.binding)
            with self.assertRaises(ev.EvidenceError):
                self.review.approved(head, self.identity)
        approved = self.record(head, "approve")
        self.assertEqual(self.review.approved(approved, self.identity), ev.document(raw)["subject"])
        self.clock.return_value += 86400
        with self.assertRaises(ev.EvidenceError):
            self.record(approved, "resubmit")

    def test_review_signature_expires_at_900_seconds(self):
        head = self.record(rev.EMPTY, "submit")
        raw, sig = self.signed_approval(head)
        self.clock.return_value = START + 900
        with self.assertRaises(ev.EvidenceError):
            self.review.append(head, raw, sig, binding=self.binding)
        fresh, fresh_sig = self.signed_approval(head)
        with self.assertRaises(ev.EvidenceError):
            self.review.append(head, fresh, sig, binding=self.binding)
        self.clock.return_value += 899
        approved = self.review.append(head, fresh, fresh_sig, binding=self.binding)
        self.assertEqual(self.review.audit(approved)["records"], 2)

    def test_expired_approval_is_still_auditable(self):
        head = self.record(self.record(rev.EMPTY, "submit"), "approve")
        self.clock.return_value = START + 86399
        self.assertEqual(self.review.approved(head, self.identity)["proof_sha256"],
                         self.binding.proof_sha256)
        self.clock.return_value += 1
        with self.assertRaises(ev.EvidenceError):
            self.review.approved(head, self.identity)
        audit = self.review.audit(head)
        self.assertIsInstance(audit, dict)
        self.assertIs(audit["latest"][0]["expired"], True)
        self.assertFalse(audit["production_approved"])

    def test_renewal_requires_same_original_and_fresh_review_signature(self):
        pending = self.record(rev.EMPTY, "submit")
        raw, old_sig = self.signed_approval(pending)
        approved = self.review.append(pending, raw, old_sig, binding=self.binding)
        self.clock.return_value += 86400
        other = replace(self.binding, inventory_sha256="1" * 64)
        with self.assertRaises(ev.EvidenceError):
            self.review.draft(approved, self.identity, "renew", REVIEWER, binding=other)
        with self.assertRaises(ev.EvidenceError):
            self.review.draft(approved, self.identity, "renew", INTAKE, binding=self.binding)
        fresh = self.review.draft(approved, self.identity, "renew", REVIEWER, binding=self.binding)
        sig = self.sign(fresh, REVIEWER)
        for signature, binding in ((old_sig, self.binding), (sig, other), (sig, None)):
            with self.assertRaises(ev.EvidenceError):
                self.review.append(approved, fresh, signature, binding=binding)
        renewed = self.review.append(approved, fresh, sig, binding=self.binding)
        self.assertEqual(self.review.approved(renewed, self.identity), ev.document(raw)["subject"])
        revoked = self.record(renewed, "revoke")
        with self.assertRaises(ev.EvidenceError):
            self.record(revoked, "renew")

    def test_resolve_requires_signed_digests_matching_images_and_unexpired_review(self):
        head = self.record(self.record(rev.EMPTY, "submit"), "approve")
        with patch.object(rev, "load_original", return_value=self.binding) as load:
            self.assertEqual(self.review.resolve(head, self.root, self.identity), self.binding)
            load.assert_called_once_with(
                self.root, self.identity, proof_sha256=self.binding.proof_sha256,
                inventory_sha256=self.binding.inventory_sha256,
            )
            images = dict(self.binding.image_digests, nginx="sha256:" + "f" * 64)
            load.return_value = replace(self.binding, image_digests=images)
            with self.assertRaises(ev.EvidenceError):
                self.review.resolve(head, self.root, self.identity)

            def expire_during_load(*args, **kwargs):
                self.clock.return_value += 86400
                return self.binding

            load.side_effect = expire_during_load
            with self.assertRaises(ev.EvidenceError):
                self.review.resolve(head, self.root, self.identity)

    def test_lease_checks_the_bound_original_and_expiry_during_use(self):
        head = self.record(self.record(rev.EMPTY, "submit"), "approve")
        other = replace(self.binding, inventory_sha256="b" * 64)
        with self.assertRaises(ev.EvidenceError), self.review.lease(head, other):
            self.fail("Lease admitted an unreviewed original")
        with self.review.lease(head, self.binding) as recheck:
            recheck()
        with self.assertRaises(ev.EvidenceError), self.review.lease(head, self.binding) as recheck:
            self.clock.return_value += 86399
            recheck()
            self.clock.return_value += 1
            recheck()
            self.fail("Lease survived expiry")
        self.assertEqual(self.clock.return_value, START + 86400)

    def test_lease_detects_an_external_history_change_at_recheck(self):
        head = self.record(self.record(rev.EMPTY, "submit"), "approve")
        first = sorted((self.store.root / "records").iterdir())[0]
        saved = self.root / "original"
        with self.review.lease(head, self.binding) as recheck:
            recheck()
            first.rename(saved)
            try:
                first.write_bytes(saved.read_bytes().rstrip(b"\n") + b" \n")
                first.chmod(0o400)
                with self.assertRaises(ev.EvidenceError):
                    recheck()
            finally:
                saved.replace(first)
            recheck()

    def test_lease_also_checks_time_at_exit(self):
        head = self.record(self.record(rev.EMPTY, "submit"), "approve")
        for delta in (-1, 86400):
            self.clock.return_value = START
            with self.subTest(delta=delta), self.assertRaises(ev.EvidenceError):
                with self.review.lease(head, self.binding) as recheck:
                    self.clock.return_value += 1
                    recheck()
                    self.clock.return_value += delta
            self.assertEqual(self.clock.return_value, START + 1 + delta)

    def test_reject_is_terminal(self):
        head = self.record(self.record(rev.EMPTY, "submit"), "reject")
        with self.assertRaises(ev.EvidenceError):
            self.review.approved(head, self.identity)
        self.clock.return_value += 86400
        for action in ("submit", "resubmit", "approve", "renew"):
            with self.assertRaises(ev.EvidenceError):
                self.record(head, action)
        self.assertEqual(len(list(self.store.entries())), 2)

    def test_revocation_invalidates_existing_approval_and_cannot_be_stripped(self):
        accepted = self.record(self.record(rev.EMPTY, "submit"), "approve")
        before = list(self.store.entries())
        revoked = self.record(accepted, "revoke")
        self.assertEqual(list(self.store.entries())[:2], before)
        for head in (accepted, revoked):
            with self.assertRaises(ev.EvidenceError):
                self.review.approved(head, self.identity)
        self.clock.return_value += 86400
        for action in ("submit", "resubmit", "approve", "renew", "revoke"):
            with self.assertRaises(ev.EvidenceError):
                self.record(revoked, action)
        # Model a stale copy of the store using the independent latest checkpoint.
        stale = EvidenceStore.create(self.root / "stale")
        for number, raw in enumerate(before, 1):
            stale.append(number, raw)
        with self.assertRaises(ev.EvidenceError):
            rev.ReviewIndex(stale, self.policy).approved(revoked, self.identity)

    def test_changed_policy_cannot_reinterpret_signed_records(self):
        head = self.record(self.record(rev.EMPTY, "submit"), "approve")
        replacement = self.load_policy(self.data | {"signers": {
            INTAKE: self.signers[INTAKE] | {"role": "reviewer"},
            REVIEWER: self.signers[REVIEWER] | {"role": "intake"},
        }})
        with self.assertRaises(ev.EvidenceError):
            rev.ReviewIndex(self.store, replacement).approved(head, self.identity)

    def historical_setup(self):
        policy = rev.encode(self.data | historical.HistoricalPolicy.context)
        self.path.write_bytes(policy)
        self.review = rev.ReviewIndex(self.store, historical.HistoricalPolicy.load(self.path, ev.digest(policy)))
        self.identity = historical.TARGET
        subject = {**historical.FIXED, "database_revision": "a" * 12,
                   **{k: ev.digest(k.encode()) for k in historical.PINS}}
        self.binding = historical.HistoricalPair(self.identity, rev.encode(subject))
        return subject

    def test_historical_subjects_and_policies_cannot_cross_into_originals(self):
        original = self.binding
        subject = self.historical_setup()
        with self.assertRaises(ev.EvidenceError):
            rev.Policy.load(self.path, self.review.policy.pin)
        with self.assertRaises(ev.EvidenceError):
            rev.Policy.describe(self.binding)
        with self.assertRaises(ev.EvidenceError):
            self.review.policy.describe(original)
        with self.assertRaises(ev.EvidenceError):
            self.review.resolve(rev.EMPTY, self.root, self.identity)
        for change in ({"kind": "original-v1"}, {"original_archive_verified": True},
                       {"source_sha": historical.CURRENT}, {"attempt": True}, {"attempt": 2},
                       {"current_attempt": 2}, {"host_snapshot_sha256": "a" * 64},
                       {"database_revision": None}, {"ci_sha256": "0"}, {"production_approved": True}):
            with self.subTest(fields=list(change)), self.assertRaises(ev.EvidenceError):
                self.review.policy.validate(subject | change)
        head = self.record(self.record(rev.EMPTY, "submit"), "approve")
        with self.assertRaises(ev.EvidenceError):
            rev.ReviewIndex(self.store, self.policy).approved(head, self.identity)

    def test_historical_projection_requires_exact_current_review(self):
        subject = self.historical_setup()
        pending = self.record(rev.EMPTY, "submit")
        with self.assertRaises(ev.EvidenceError):
            historical.project(self.review, pending, self.root, self.identity)
        head = self.record(pending, "approve")
        with patch.object(historical, "load_pair", return_value=self.binding) as loader:
            result = historical.project(self.review, head, self.root, self.identity)
            loader.assert_called_once_with(self.root, self.identity, subject["ci_sha256"])
            self.assertEqual(result["projected_active_sha"], historical.PREVIOUS)
            self.assertEqual(result["projected_previous_sha"], historical.CURRENT)
            self.assertFalse(result["rollback_authorized"] or result["rollback_performed"])
            with self.assertRaises(ev.EvidenceError):
                historical.project(self.review, head, self.root, historical.ACTIVE)
            for key in historical.PINS:
                loader.return_value = replace(self.binding, record=rev.encode(subject | {key: "a" * 64}))
                with self.subTest(key=key), self.assertRaises(ev.EvidenceError):
                    historical.project(self.review, head, self.root, self.identity)
            loader.return_value = self.binding
            self.clock.return_value = START + rev.DAY
            with self.assertRaises(ev.EvidenceError):
                historical.project(self.review, head, self.root, self.identity)
            revoked = self.record(head, "revoke")
            for checkpoint in (head, revoked):
                with self.assertRaises(ev.EvidenceError):
                    historical.project(self.review, checkpoint, self.root, self.identity)

    def test_historical_ci_checks_both_main_runs_even_with_new_pin(self):
        releases = {}
        for source in (historical.ACTIVE, historical.TARGET):
            members = fixture.original(source.sha, fixture.TREE, b"test")
            releases[source.sha] = {
                key: ev.document(members[key + "-evidence.json"]) | {"source_ci_run_id": source.run}
                for key in ("ci", "workflow")
            }
        raw = rev.encode({"schema_version": 1, "kind": "historical-ci-observation", "releases": releases})
        with patch.object(historical, "source_tree", return_value=fixture.TREE):
            historical._check_observations(raw, ev.digest(raw))
            with self.assertRaises(ev.EvidenceError):
                historical._check_observations(raw, "0" * 64)
            for sha in releases:
                for key, change in (("ci", {"ref": "refs/heads/feature"}), ("ci", {"source_ci_run_attempt": 2}),
                                    ("ci", {"jobs": {"CI Gate": "success"}}), ("workflow", {"workflow_id": 1}),
                                    ("workflow", {"preparation_sha256": "c" * 64})):
                    altered = ev.document(raw)
                    altered["releases"][sha][key].update(change)
                    changed = rev.encode(altered)
                    with self.subTest(sha=sha, change=change), self.assertRaises(ev.EvidenceError):
                        historical._check_observations(changed, ev.digest(changed))
            for invalid in (raw + b" ", rev.encode({"releases": {}}), b'{"releases":{},"releases":{}}'):
                with self.assertRaises(ev.EvidenceError):
                    historical._check_observations(invalid, ev.digest(invalid))
