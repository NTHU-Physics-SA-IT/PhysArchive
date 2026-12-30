"""Unix store tests in isolated, disposable directories only."""

from __future__ import annotations

import fcntl
import hashlib
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ci"))
try:
    import evidence_store as storage
    from deployment_evidence import EvidenceError
    from evidence_store import EvidenceStore
finally:
    sys.path.pop(0)


class EvidenceStoreTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.base = Path(scratch.name)
        self.path = self.base / "private"
        self.store = EvidenceStore.create(self.path)
        self.objects = self.path / "objects"
        self.records = self.path / "records"

    def test_create_only_and_readback(self):
        self.assertEqual(sorted(p.name for p in self.path.iterdir()), ["objects", "records"])
        for path in (self.path, self.objects, self.records):
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o700)
        with self.assertRaises(EvidenceError):
            EvidenceStore.create(self.path)
        missing = self.base / "missing"
        with self.assertRaises(EvidenceError):
            EvidenceStore(missing)
        self.assertFalse(missing.exists())
        data = b"\x00original\n"
        with self.store.locked(write=True) as store:
            key = store.put(data)
            self.assertEqual(key, hashlib.sha256(data).hexdigest())
            inode = (self.objects / key).stat().st_ino
            self.assertEqual(store.put(data), key)
            self.assertEqual((self.objects / key).stat().st_ino, inode)
            self.assertEqual(store.get(key, len(data)), data)
            store.append(1, b"first")
            store.append(2, b"second")
        reader = EvidenceStore(self.path)
        self.assertEqual(reader.get(key, len(data)), data)
        self.assertEqual(list(reader.entries()), [b"first", b"second"])
        for item in (self.objects / key, self.records / "000000000001.json"):
            self.assertEqual(stat.S_IMODE(item.stat().st_mode), 0o400)
            self.assertEqual(item.stat().st_nlink, 1)

    def test_checkout_and_indirect_paths_rejected(self):
        # Model the checkout with a disposable directory. Never create test
        # paths in the repository, even if the guard regresses.
        project = self.base / "project"
        project.mkdir()
        with patch.object(storage, "ROOT", project.resolve()):
            with self.assertRaises(EvidenceError):
                EvidenceStore.create(project / "store")
            self.assertEqual(list(project.iterdir()), [])
        redirect = self.base / "redirect"
        redirect.symlink_to(self.path, target_is_directory=True)
        with self.assertRaises(EvidenceError):
            EvidenceStore(redirect)
        with self.assertRaises(EvidenceError):
            EvidenceStore.create(redirect / "store")
        self.assertFalse((self.path / "store").exists())
        loop = self.base / "loop"
        loop.symlink_to(loop, target_is_directory=True)
        with self.assertRaises(EvidenceError):
            EvidenceStore.create(loop / "store")

    def test_validate_directories_on_open_and_reuse(self):
        for path in (self.path, self.objects, self.records):
            with self.subTest(path=path.name):
                path.chmod(0o750)
                with self.assertRaises(EvidenceError):
                    EvidenceStore(self.path)
                with self.assertRaises(EvidenceError):
                    self.store.put(b"x")
                path.chmod(0o700)
        with patch.object(storage.os, "geteuid", return_value=os.geteuid() + 1):
            with self.assertRaises(EvidenceError):
                EvidenceStore(self.path)
        for path in (self.objects, self.records, self.path):
            original = path.with_suffix(".original")
            path.rename(original)
            path.symlink_to(original, target_is_directory=True)
            with self.assertRaises(EvidenceError):
                EvidenceStore(self.path)
            with self.assertRaises(EvidenceError):
                list(self.store.entries())
            path.unlink()
            original.rename(path)
        self.objects.rename(self.base / "prior")
        self.objects.mkdir(mode=0o700)
        with self.assertRaises(EvidenceError):
            self.store.put(b"replaced")
        self.assertEqual(list(self.objects.iterdir()), [])

    def test_invalid_object_requests(self):
        key = self.store.put(b"xyz")
        for digest, limit in (
            (key, 2), (key, -1), (key, True), (key, 4.0),
            (key.upper(), 3), ("../" + key, 3), ("0" * 64, 3), (None, 3),
        ):
            with self.subTest(digest=digest, limit=limit), self.assertRaises(EvidenceError):
                self.store.get(digest, limit)
        with self.assertRaises(EvidenceError):
            self.store.put("not bytes")
        self.assertEqual(self.store.get(self.store.put(b""), 0), b"")

    def test_conflicting_object_is_never_replaced(self):
        key = self.store.put(b"abc")
        path = self.objects / key
        path.chmod(0o600)
        with self.assertRaises(EvidenceError):
            self.store.get(key, 3)
        path.write_bytes(b"bad")
        path.chmod(0o400)
        with self.assertRaises(EvidenceError):
            self.store.get(key, 3)
        with self.assertRaises(EvidenceError):
            self.store.put(b"abc")
        self.assertEqual(path.read_bytes(), b"bad")

    def test_no_symlinks_hardlinks_or_special_files(self):
        data = b"abc"
        target = self.base / "other"
        target.write_bytes(data)
        target.chmod(0o400)
        key = hashlib.sha256(data).hexdigest()
        obj = self.objects / key
        record = self.records / "000000000001.json"
        for kind in ("symlink", "hardlink", "fifo"):
            with self.subTest(kind=kind):
                for path in (obj, record):
                    if kind == "symlink":
                        path.symlink_to(target)
                    elif kind == "hardlink":
                        os.link(target, path)
                    else:
                        os.mkfifo(path, 0o400)
                with self.assertRaises(EvidenceError):
                    self.store.put(data)
                with self.assertRaises(EvidenceError):
                    self.store.get(key, 3)
                with self.assertRaises(EvidenceError):
                    list(self.store.entries())
                self.assertEqual(target.read_bytes(), data)
                obj.unlink()
                record.unlink()

    def test_sequence_limits_and_missing_or_unexpected_entries(self):
        for sequence in (0, 2, -1, 1.0, True, 10**12):
            with self.subTest(sequence=sequence), self.assertRaises(EvidenceError):
                self.store.append(sequence, b"one")
        for data in (b"", b"a" * 65537, "not bytes"):
            with self.assertRaises(EvidenceError):
                self.store.append(1, data)
        self.store.append(1, b"a" * 65536)
        with self.assertRaises(EvidenceError):
            self.store.append(1, b"duplicate")
        self.assertEqual(list(self.store.entries()), [b"a" * 65536])
        extra = self.records / "unexpected"
        extra.touch()
        with self.assertRaises(EvidenceError):
            list(self.store.entries())
        extra.unlink()
        self.store.append(2, b"two")
        (self.records / "000000000001.json").unlink()
        with self.assertRaises(EvidenceError):
            list(self.store.entries())
        with self.assertRaises(EvidenceError):
            self.store.append(1, b"unexpected replacement")

    def test_bounded_records_and_iterator_cannot_outlive_transaction(self):
        self.store.append(1, b"one")
        self.store.append(2, b"two")
        with self.store.locked(write=False):
            iterator = self.store.entries()
            self.assertEqual(next(iterator), b"one")
        with self.assertRaises(EvidenceError):
            next(iterator)
        path = self.records / "000000000002.json"
        path.chmod(0o600)
        path.write_bytes(b"x" * 65537)
        path.chmod(0o400)
        with self.assertRaises(EvidenceError):
            list(self.store.entries())

    def test_flock_shared_reader_and_exclusive_writer(self):
        key = self.store.put(b"read")
        fd = os.open(self.path, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, fd)
        with self.store.locked(write=False):
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
            fcntl.flock(fd, fcntl.LOCK_UN)
            with self.assertRaises(BlockingIOError):
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaises(EvidenceError):
                self.store.append(1, b"blocked")
            self.assertEqual(self.store.get(key, 4), b"read")
        with self.store.locked(write=True):
            with self.assertRaises(BlockingIOError):
                fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
            self.store.append(1, b"allowed")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fcntl.flock(fd, fcntl.LOCK_UN)

    def test_no_publish_on_sync_failure_or_create_collision(self):
        with patch.object(storage.os, "fsync", side_effect=OSError):
            with self.assertRaises(EvidenceError):
                self.store.put(b"unflushed")
        self.assertEqual(list(self.objects.iterdir()), [])
        with patch.object(storage.os, "link", side_effect=FileExistsError):
            with self.assertRaises(EvidenceError):
                self.store.append(1, b"collision")
        self.assertEqual(list(self.records.iterdir()), [])
        self.assertEqual(sorted(p.name for p in self.path.iterdir()), ["objects", "records"])

    def test_interrupted_unlink_leaves_readable_objects_and_records(self):
        data = b"published"
        key = hashlib.sha256(data).hexdigest()
        # Let both the real link and directory fsync happen, then interrupt
        # removal of the temporary name. The caller never received success.
        with patch.object(storage.os, "unlink", side_effect=OSError):
            with self.assertRaises(EvidenceError):
                self.store.put(data)
            with self.assertRaises(EvidenceError):
                self.store.append(1, b"first")
        pending = set(self.path.glob(".pending-*"))
        self.assertEqual(len(pending), 2)
        reopened = EvidenceStore(self.path)
        self.assertEqual(reopened.get(key, len(data)), data)
        self.assertEqual(reopened.put(data), key)
        self.assertEqual(list(reopened.entries()), [b"first"])
        with self.assertRaises(EvidenceError):
            reopened.append(1, b"replacement")
        reopened.append(2, b"second")
        self.assertEqual(list(reopened.entries()), [b"first", b"second"])
        self.assertEqual(set(self.path.glob(".pending-*")), pending)
        self.assertTrue(all(p.stat().st_nlink == 2 for p in pending))

    def test_only_one_genuine_staging_name_can_be_the_second_link(self):
        data = b"proof"
        key = self.store.put(data)
        obj = self.objects / key
        pending = self.path / (".pending-" + "a" * 32)
        for wrong in (pending.with_suffix(".bad"), self.path / (".pending-" + "a" * 31),
                      self.path / (".pending-" + "B" * 32), self.base / pending.name):
            with self.subTest(name=wrong.name):
                os.link(obj, wrong)
                pending.symlink_to(obj)
                with self.assertRaises(EvidenceError):
                    self.store.get(key, len(data))
                pending.unlink()
                wrong.unlink()
        os.link(obj, pending)
        extra = self.base / "third"
        os.link(obj, extra)
        with self.assertRaises(EvidenceError):
            self.store.get(key, len(data))
        extra.unlink()
        pending.chmod(0o600)
        with self.assertRaises(EvidenceError):
            self.store.get(key, len(data))
        pending.write_bytes(b"wrong")
        pending.chmod(0o400)
        with self.assertRaises(EvidenceError):
            self.store.get(key, len(data))
        with self.assertRaises(EvidenceError):
            self.store.put(data)
