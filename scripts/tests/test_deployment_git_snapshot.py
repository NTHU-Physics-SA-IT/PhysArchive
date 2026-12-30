"""Offline tests with a read-only source checkout and disposable bare storage."""

from __future__ import annotations

import os
import stat
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ci"))
try:
    import deployment_git_snapshot as snapshot
    from deployment_evidence import EvidenceError, _git, source_tree
finally:
    sys.path.pop(0)


class GitSnapshotTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sha = _git("rev-parse", "HEAD").decode().strip()
        cls.root_tree = _git("rev-parse", "HEAD^{tree}").decode().strip()
        cls.pack = snapshot.pack_commit(cls.sha)
        cls.ids = {cls.sha, cls.root_tree}
        cls.ids.update(
            row.split(b"\t", 1)[0].split()[2].decode()
            for row in _git("ls-tree", "--full-tree", "-rtz", cls.sha).rstrip(b"\0").split(b"\0")
        )

    def reject(self, pack, sha=None):
        with self.assertRaises(EvidenceError):
            with snapshot.isolated_commit(pack, self.sha if sha is None else sha):
                self.fail("Invalid snapshot reached the reader.")

    @staticmethod
    def custom_pack(oids):
        return _git("pack-objects", "--stdout", data=("\n".join(sorted(oids)) + "\n").encode())

    def test_private_bare_readback_contains_only_exact_commit_tree_and_blobs(self):
        self.assertEqual(self.pack, snapshot.pack_commit(self.sha))
        with snapshot.isolated_commit(self.pack, self.sha) as root:
            self.assertEqual(stat.S_IMODE(root.stat().st_mode), 0o700)
            where = ("-C", str(root))
            self.assertEqual(_git(*where, "rev-parse", "--is-bare-repository"), b"true\n")
            self.assertFalse(_git(*where, "for-each-ref"))
            self.assertFalse((root / "objects/info/alternates").exists())
            self.assertFalse((root / "hooks").exists())
            self.assertFalse((root / "scripts").exists())
            actual = _git(*where, "cat-file", "--batch-all-objects",
                          "--batch-check=%(objectname)").decode().splitlines()
            self.assertCountEqual(actual, self.ids)
            self.assertEqual(_git(*where, "cat-file", "commit", self.sha),
                             _git("cat-file", "commit", self.sha))
            self.assertEqual(source_tree(self.sha, git_root=root), source_tree(self.sha))
        self.assertFalse(root.exists())

    def test_cleans_up_after_reader_exception(self):
        with self.assertRaisesRegex(RuntimeError, "reader failed"):
            with snapshot.isolated_commit(self.pack, self.sha) as root:
                raise RuntimeError("reader failed")
        self.assertFalse(root.exists())

    def test_requires_exact_full_commit(self):
        for value in ("HEAD", "HEAD^{tree}", self.sha[:8], self.root_tree, "0" * 40, None):
            with self.subTest(value=value), self.assertRaises(EvidenceError):
                snapshot.pack_commit(value)
        for value in ("HEAD", self.sha[:8], self.root_tree, "0" * 40):
            with self.subTest(value=value):
                self.reject(self.pack, value)

    def test_invalid_pack_bytes_or_trailing_data(self):
        flipped = bytearray(self.pack)
        flipped[-21] ^= 1
        for sample in (
            b"", b"bad" * 20, bytes(flipped), self.pack[:-1],
            self.pack + b"junk", self.pack + self.pack[-20:],
        ):
            with self.subTest(size=len(sample)):
                self.reject(sample)

    def test_oversized_input_and_invalid_header_counts(self):
        with patch.object(snapshot, "MAX_PACK_SIZE", len(self.pack) - 1):
            self.reject(self.pack)
            with self.assertRaises(EvidenceError):
                snapshot.pack_commit(self.sha)
        for n in (0, 1, snapshot.MAX_OBJECTS + 1):
            self.reject(self.pack[:8] + n.to_bytes(4, "big") + self.pack[12:])

    def test_expanded_limits_apply_to_both_directions(self):
        with patch.object(snapshot, "MIB", 1):
            with self.assertRaises(EvidenceError):
                snapshot.pack_commit(self.sha)
            self.reject(self.pack)

    def test_valid_pack_with_missing_commit_or_root_is_rejected(self):
        without_commit = self.ids - {self.sha}
        self.reject(self.custom_pack(without_commit))
        self.reject(self.custom_pack(self.ids - {self.root_tree}))

    def test_valid_pack_with_surplus_blob_is_rejected(self):
        with snapshot.isolated_commit(self.pack, self.sha) as root:
            # Create a stray object in the disposable bare repository only.
            where = ("-C", str(root))
            oid = _git(*where, "hash-object", "-w", "--stdin", data=b"unrelated test-only blob")
            self.assertNotIn(oid.decode().strip(), self.ids)
            data = ("\n".join(sorted(self.ids)) + "\n").encode() + oid
            extra = _git(*where, "pack-objects", "--stdout", data=data)
        self.reject(extra)

    def test_no_fallback_to_callers_object_database(self):
        blob = _git("rev-parse", "HEAD:.github/workflows/main.yml").decode().strip()
        missing = self.custom_pack(self.ids - {blob})
        objects = _git("rev-parse", "--path-format=absolute", "--git-path", "objects").decode().strip()
        with patch.dict(os.environ, {"GIT_ALTERNATE_OBJECT_DIRECTORIES": objects}):
            self.reject(missing)


if __name__ == "__main__":
    unittest.main()
