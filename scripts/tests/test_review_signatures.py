"""OpenSSH interoperability with disposable test keys. No real SSH identities."""

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ci"))
try:
    import review_signatures as review
    from deployment_evidence import EvidenceError
finally:
    sys.path.pop(0)


class ReviewSignaturesTests(unittest.TestCase):
    message = b'{"decision":"offline-test"}\n'

    @classmethod
    def keygen(cls, *args, data=b""):
        return subprocess.run(
            ["/usr/bin/ssh-keygen", *args], input=data, cwd=cls.root, env={},
            check=True, capture_output=True, timeout=10,
        ).stdout

    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.root = Path(tmp.name)
        cls.keys = {}
        for name in ("alice", "bob"):
            cls.keygen("-q", "-t", "ed25519", "-C", "", "-N", "", "-f", name)
            cls.keys[name] = (cls.root / (name + ".pub")).read_text().strip()
        cls.signature = cls.keygen(
            "-Y", "sign", "-f", "alice", "-n", "physarchive-offline-review-v1", data=cls.message,
        )

    def test_exact_signature_and_allowlist(self):
        review.validate_signers(self.keys)
        review.verify_signature("alice", self.keys["alice"], self.message, self.signature)

    def test_reject_wrong_message_namespace_or_public_key(self):
        other = self.keygen("-Y", "sign", "-f", "alice", "-n", "file", data=self.message)
        for key, message, signature in (
            ("bob", self.message, self.signature),
            ("alice", self.message.rstrip(), self.signature),
            ("alice", self.message, other),
        ):
            with self.subTest(key=key, message=message), self.assertRaises(EvidenceError):
                review.verify_signature(key, self.keys[key], message, signature)

    def test_allowlist_rejects_ambiguous_signers_and_keys(self):
        key = self.keys["alice"]
        for name in ("", "*", "-f", "a,b", "Alice", "a\nb", "a\tb", "a@b", "a"*41, None):
            with self.subTest(name=name), self.assertRaises(EvidenceError):
                review.validate_signers({name: key})
        for value in (None, key + "\n", key + " alice", key + "\n* " + key,
                      key.replace(" ", "\t"), key.replace(" ", "  "), key[:-1],
                      key.replace("ed25519", "ed25519-cert-v01@openssh.com"),
                      "ssh-ed25519 " + "A"*68, "ssh-rsa " + key.split()[1]):
            with self.subTest(value_type=type(value)), self.assertRaises(EvidenceError):
                review.validate_signers({"alice": value})
        for policy in ({}, {"alice": key, "bob": key}, [], None):
            with self.assertRaises(EvidenceError):
                review.validate_signers(policy)

    def test_reject_malformed_call_before_process(self):
        with patch.object(review.subprocess, "run") as runner:
            for signature in (b"", self.signature * 2, self.signature + b"trailing",
                              b"X"*8192, None):
                with self.assertRaises(EvidenceError):
                    review.verify_signature("alice", self.keys["alice"], self.message, signature)
            for message in (None, "not bytes", b"", b"Z"*65537):
                with self.assertRaises(EvidenceError):
                    review.verify_signature("alice", self.keys["alice"], message, self.signature)
            with self.assertRaises(EvidenceError):
                review.verify_signature("*", self.keys["alice"], self.message, self.signature)
            runner.assert_not_called()

    def test_verifier_unavailable_or_hung(self):
        for error in (OSError("not available"), subprocess.TimeoutExpired("verify", 10)):
            with patch.object(review.subprocess, "run", side_effect=error) as runner:
                with self.assertRaises(EvidenceError):
                    review.verify_signature("alice", self.keys["alice"], self.message, self.signature)
                self.assertEqual(runner.call_args.kwargs["env"], {})
                self.assertFalse(Path(runner.call_args.kwargs["cwd"]).exists())


if __name__ == "__main__":
    unittest.main()
