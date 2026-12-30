"""Run both offline entry points in isolated interpreters with disposable inputs."""

import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
REVIEW = HERE.parent / "ci" / "review_deployment_evidence.py"
REHEARSE = HERE / "simulate_archived_rollback.py"
PIN = "a" * 64
HEAD = "0" * 64
GLOBAL = ("--index", "index", "--policy", "policy.json", "--policy-sha256", PIN)
BASE = (*GLOBAL, "--head", HEAD)
TARGET = ("--target-sha", "b" * 40, "--source-ci-run-id", "1", "--source-ci-run-attempt", "1")
ARCHIVE = ("--directory", "archive")
PINS = ("--proof-sha256", PIN, "--inventory-sha256", PIN)
SIM = (*TARGET, *ARCHIVE, "--synthetic-previous-db", "c" * 12)
TRUST = ("--review-index", "index", "--review-policy", "policy.json",
         "--review-policy-sha256", PIN, "--review-head", HEAD)


class ReviewCliTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def invoke(self, script, *args):
        return subprocess.run(
            [sys.executable, "-I", "-B", "-S", script, *args],
            env={"GIT_NO_LAZY_FETCH": "1", "GIT_ALLOW_PROTOCOL": ""}, cwd=self.root,
            stdin=subprocess.DEVNULL, timeout=10, text=True, capture_output=True,
        )

    def invalid(self, script, *args):
        with self.subTest(script=script.name, args=args):
            result = self.invoke(script, *args)
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertIn("usage:", result.stderr)
            self.assertEqual(result.stdout, "")
            self.assertEqual(list(self.root.iterdir()), [])

    def test_review_rejects_ambiguous_or_missing_options(self):
        self.invalid(REVIEW, *BASE, "--head=" + PIN, "audit")
        self.invalid(REVIEW, *GLOBAL, "--hea", HEAD, "init")
        self.invalid(REVIEW, *GLOBAL, "audit")
        self.invalid(REVIEW, *BASE, "check", *TARGET, "--dir", "archive")
        self.invalid(REVIEW, *BASE, "check", *TARGET, *ARCHIVE, "--target-sha=" + "c" * 40)
        self.invalid(REVIEW, *BASE, "append", *TARGET, "--signer", "bob", "--action", "reject",
                     "--message", "decision")

    def test_check_never_accepts_caller_supplied_pins(self):
        for pins in (PINS[:2], PINS[2:], PINS):
            self.invalid(REVIEW, *BASE, "check", *TARGET, *ARCHIVE, *pins)

    def test_historical_uses_separate_pin_and_no_override_on_readback(self):
        historical = ("--historical-pair", *BASE)
        draft = ("draft", *TARGET, "--signer", "demo", "--action", "approve", *ARCHIVE)
        ci_pin = ("--ci-sha256", PIN)
        for extra in ((), PINS, (*PINS, *ci_pin), (*ci_pin, *ci_pin)):
            self.invalid(REVIEW, *historical, *draft, *extra)
        self.invalid(REVIEW, *BASE, *draft, *ci_pin)
        self.invalid(REVIEW, *historical, "check", *TARGET, *ARCHIVE, *ci_pin)
        self.invalid(REVIEW, *historical, "draft", *TARGET, "--signer", "demo",
                     "--action", "revoke", *ci_pin)

    def test_draft_and_append_only_accept_evidence_for_positive_decisions(self):
        for operation, extra in (("draft", ()), ("append", ("--message", "m", "--signature", "s"))):
            args = (*BASE, operation, *TARGET, *extra, "--signer", "bob", "--action")
            for action in ("reject", "revoke"):
                self.invalid(REVIEW, *args, action, *ARCHIVE)
                self.invalid(REVIEW, *args, action, *ARCHIVE, *PINS)
            for action in ("submit", "resubmit", "approve", "renew"):
                self.invalid(REVIEW, *args, action, *ARCHIVE, *PINS[:2])

    def test_rehearsal_requires_exactly_one_complete_source_of_trust(self):
        self.invalid(REHEARSE, *SIM, *TRUST, "--review-head=" + PIN)
        self.invalid(REHEARSE, *SIM, *TRUST[:-2], "--review-hea", HEAD)
        for options in ((), PINS[:2], TRUST[:-2], (*TRUST, *PINS), (*TRUST, *PINS[:2]),
                        (*PINS, *TRUST[:2])):
            self.invalid(REHEARSE, *SIM, *options)

    def test_init_with_nonempty_checkpoint_does_not_create_index(self):
        signers = {}
        for role in ("intake", "reviewer"):
            subprocess.run(
                ["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-C", "", "-N", "", "-f", role],
                env={}, cwd=self.root, stdin=subprocess.DEVNULL, timeout=10, check=True,
            )
            public = (self.root / (role + ".pub")).read_text().strip()
            signers[role] = {"role": role, "key": public}
        policy = json.dumps({"schema_version": 1, "scope": "offline-test",
                             "repository": "NTHU-Physics-SA-IT/PhysArchive",
                             "signers": signers}).encode()
        (self.root / "policy.json").write_bytes(policy)
        args = (*GLOBAL[:-1], hashlib.sha256(policy).hexdigest(), "--head")
        refused = self.invoke(REVIEW, *args, PIN, "init")
        self.assertEqual(refused.returncode, 1, refused.stderr)
        self.assertIn("empty checkpoint", refused.stderr)
        self.assertFalse((self.root / "index").exists())
        initialized = self.invoke(REVIEW, *args, HEAD, "init")
        self.assertEqual(initialized.returncode, 0, initialized.stderr)
        self.assertEqual(json.loads(initialized.stdout)["head"], HEAD)
