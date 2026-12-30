"""Offline contract tests. All CI results and image digests below are synthetic."""

from __future__ import annotations

import contextlib
import gzip
import hashlib
import io
import json
import subprocess
import sys
import tarfile
import tempfile
import unittest
import warnings
import zipfile
from pathlib import Path
from unittest.mock import patch

CI = Path(__file__).resolve().parents[1] / "ci"
sys.path.insert(0, str(CI))
try:
    import deployment_evidence as proof
    import verify_deployment_evidence as cli
    from deployment_source_archive import verify_source_archive
finally:
    sys.path.pop(0)

MAIN = ".github/workflows/main.yml"
PREP = ".github/workflows/deploy.yml"
JOBS = (
    "Detect CI mode", "lint / backend", "lint / frontend", "test / migration-safety",
    "test / backend-shard-a", "test / backend-shard-b", "test / backend-coverage",
    "test / frontend-unit", "test / frontend-e2e-chromium", "test / frontend-e2e-firefox",
    "test / frontend-e2e-webkit", "test / frontend-e2e", "build / backend",
    "build / frontend", "Full CI Attestation", "CI Gate", "Publish production image authority",
    "Prepare immutable production candidate / prepare",
)
SHA = "a" * 40
FRONT = "sha256:" + "1" * 64
BACK = "sha256:" + "2" * 64
NGINX = "sha256:029d4461bd98f124e531380505ceea2072418fdf28752aa73b7b273ba3048903"
STAMP = "2026-11-01T08:09:10Z"
SAMPLE = {MAIN: b"test main", PREP: b"test deploy", "script": b"synthetic"}
TREE = proof.SourceTree(
    "b" * 40, {MAIN: "c" * 40}, {n: proof.digest(b) for n, b in SAMPLE.items()},
    {MAIN: 0o644, PREP: 0o644, "script": 0o755},
)


def encode(data):
    return (json.dumps(data, sort_keys=True, separators=(",", ":")) + "\n").encode()


def inventory(files):
    return "".join(f"{value}  {name}\n" for name, value in files.items()).encode()


def package(sha, tree, *, initial=b"", extra=None, mode=None):
    stream = io.BytesIO(initial)
    with tarfile.open(fileobj=stream, mode="a" if initial else "w") as tar:
        entries = [] if initial else list(SAMPLE.items())
        entries.extend([
            (".release-source-sha", f"{sha}\n".encode()),
            (".release-files.sha256", inventory(tree.hashes)),
        ])
        for name, content in entries:
            info = tarfile.TarInfo(name)
            info.mode = tree.modes.get(name, 0o600)
            if name == "script" and mode is not None:
                info.mode = mode
            info.size = len(content)
            tar.addfile(info, io.BytesIO(content))
        if extra:
            tar.addfile(extra)
    return gzip.compress(stream.getvalue(), mtime=0)


def original(sha, tree, archive):
    source = {
        "schema_version": 1, "repository": "NTHU-Physics-SA-IT/PhysArchive",
        "source_sha": sha, "tree_sha": tree.tree_sha,
        "source_ci_run_id": 123, "source_ci_run_attempt": 1,
    }
    registry = "ghcr.io/nthu-physics-sa-it/pastexam"
    file_list = inventory(tree.hashes)
    package_hash = proof.digest(archive)
    authority = f"source_sha={sha}\nfrontend_digest={FRONT}\nbackend_digest={BACK}\n".encode()
    manifest = (
        f"release_sha={sha}\nworkflow_run_id=123\nworkflow_run_attempt=1\n"
        "source_ci_run_id=123\nsource_ci_run_attempt=1\n"
        f"frontend_image={registry}:frontend-{sha}@{FRONT}\nfrontend_image_digest={FRONT}\n"
        f"backend_image={registry}:backend-{sha}@{BACK}\nbackend_image_digest={BACK}\n"
        f"nginx_image=nginx:1.29.2@{NGINX}\nnginx_image_digest={NGINX}\ncreated_at={STAMP}\n"
        f"source_archive_sha256={package_hash}\nrelease_files_sha256={proof.digest(file_list)}\n"
    ).encode()
    receipt = encode({
        "schema_version": 1, "source_sha": sha, "source_ci_run_id": 123,
        "source_ci_run_attempt": 1, "workflow_run_id": 123, "workflow_run_attempt": 1,
        "kind": "production-candidate-preparation", "prepared_at": STAMP,
        "image_digests": {"frontend": FRONT, "backend": BACK, "nginx": NGINX},
        "package_sha256": package_hash, "release_manifest_sha256": proof.digest(manifest),
        "release_files_sha256": proof.digest(file_list), "outcome": "verified",
        "release_id": sha, "release_path": f"releases/{sha}",
    })
    return {
        "provenance.json": encode({
            **source, "kind": "original", "image_authority_sha256": proof.digest(authority),
            "candidate_receipt_sha256": proof.digest(receipt),
            "release_manifest_sha256": proof.digest(manifest), "source_archive_sha256": package_hash,
        }),
        "ci-evidence.json": encode({
            **source, "event": "push", "ref": "refs/heads/main", "mode": "full",
            "status": "completed", "conclusion": "success", "jobs": dict.fromkeys(JOBS, "success"),
        }),
        "workflow-evidence.json": encode({
            **source, "workflow_id": 299724871, "workflow_path": MAIN,
            "workflow_revision": tree.objects[MAIN], "workflow_sha256": tree.hashes[MAIN],
            "preparation_path": PREP, "preparation_sha256": tree.hashes[PREP],
        }),
        "candidate-receipt.json": receipt,
        "candidate-receipt.sha256": inventory({"candidate-receipt.json": proof.digest(receipt)}),
        "production-image-authority.env": authority, "release-manifest.env": manifest,
        ".release-source-sha": f"{sha}\n".encode(), ".release-files.sha256": file_list,
    }


def write_bundle(path, files, *, extra=None):
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as out:
        for name, data in files.items():
            out.writestr(name, data)
        if "SHA256SUMS" not in files:
            hashes = {name: proof.digest(files[name]) for name in sorted(files)}
            out.writestr("SHA256SUMS", inventory(hashes))
        if extra is not None:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", UserWarning)
                out.writestr(extra, b"duplicate or unsafe")
    return proof.digest(path.read_bytes())


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.bundle = Path(folder.name) / "proof.zip"
        self.archive = Path(folder.name) / "candidate.tar.gz"
        raw = package(SHA, TREE)
        self.archive.write_bytes(raw)
        self.files = original(SHA, TREE, raw)

    def args(self, pin, sha=SHA):
        return [
            "--mode", "original", "--release-sha", sha, "--source-ci-run-id", "123",
            "--source-ci-run-attempt", "1", "--bundle", str(self.bundle),
            "--expected-sha256", pin, "--source-archive", str(self.archive),
        ]

    def check(self, files, *, success=False, pin=None, extra=None):
        calculated = write_bundle(self.bundle, files, extra=extra)
        out, err = io.StringIO(), io.StringIO()
        with patch.object(cli, "source_tree", return_value=TREE), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = cli.main(self.args(calculated if pin is None else pin))
        if success:
            self.assertEqual(status, 0, err.getvalue())
            result = json.loads(out.getvalue())
            self.assertIs(result["deployment_authorized"], False)
            self.assertEqual(
                result.get("candidate_receipt_sha256"),
                hashlib.sha256(files["candidate-receipt.json"]).hexdigest(),
            )
        else:
            self.assertEqual(status, 1)
            self.assertEqual(out.getvalue(), "")
            self.assertIn("Evidence rejected", err.getvalue())

    def test_original(self):
        self.check(self.files, success=True)

    def test_cli_with_real_local_git_archive_and_synthetic_ci(self):
        sha = proof._git("rev-parse", "HEAD").decode().strip()
        tree = proof.source_tree(sha)
        initial = proof._git("-c", "tar.umask=0022", "archive", "--format=tar", sha)
        raw = package(sha, tree, initial=initial)
        self.archive.write_bytes(raw)
        files = original(sha, tree, raw)
        pin = write_bundle(self.bundle, files)
        command = [sys.executable, "-I", "-B", str(CI / "verify_deployment_evidence.py")]
        result = subprocess.run(command + self.args(pin, sha), capture_output=True, timeout=90)
        self.assertEqual(result.returncode, 0, result.stderr)
        data = json.loads(result.stdout)
        self.assertEqual(data["tracked_files"], len(tree.hashes))
        self.assertEqual(
            data.get("candidate_receipt_sha256"),
            hashlib.sha256(files["candidate-receipt.json"]).hexdigest(),
        )
        self.assertEqual(data["status"], "verified-against-supplied-pin")
        self.assertIs(data["original_archive_verified"], True)
        self.assertIs(data["deployment_authorized"], False)

    def test_bad_or_missing_independent_pin(self):
        for pin in ("", "0" * 64):
            with self.subTest(pin=pin):
                self.check(self.files, pin=pin)

    def test_duplicate_mode_cannot_replace_an_explicit_mode(self):
        args = self.args(write_bundle(self.bundle, self.files))
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as exit_code:
            cli.main(["--mode=reconstructed", *args])
        self.assertEqual(exit_code.exception.code, 2)

    def test_bad_sources_and_jobs_even_with_new_inventory_and_pin(self):
        for name, changes in [
            ("ci-evidence.json", {"event": "pull_request"}),
            ("ci-evidence.json", {"mode": "equivalent-merge"}),
            ("ci-evidence.json", {"ref": "refs/heads/feature"}),
            ("ci-evidence.json", {"source_ci_run_attempt": True}),
            ("ci-evidence.json", {"source_ci_run_id": 999}),
            ("ci-evidence.json", {"jobs": dict.fromkeys(JOBS[:-1], "success")}),
            ("ci-evidence.json", {"jobs": dict.fromkeys(JOBS, "success") | {"CI Gate": "skipped"}}),
            ("provenance.json", {"repository": "other/fork"}),
            ("provenance.json", {"kind": "reconstructed"}),
            ("provenance.json", {"deployment_authorized": True}),
            ("provenance.json", {"source_archive_sha256": "e" * 64}),
            ("workflow-evidence.json", {"tree_sha": "0" * 40}),
            ("workflow-evidence.json", {"workflow_id": 1}),
            ("workflow-evidence.json", {"workflow_revision": "4" * 40}),
            ("workflow-evidence.json", {"preparation_sha256": "6" * 64}),
        ]:
            with self.subTest(name=name, field=list(changes)):
                value = encode(json.loads(self.files[name]) | changes)
                self.check(self.files | {name: value})

    def test_bad_inventory_authority_or_receipt(self):
        for name, data in [
            ("SHA256SUMS", b""),
            ("ci-evidence.json", b'{"mode":"full",' + self.files["ci-evidence.json"][1:]),
            ("production-image-authority.env", self.files[proof.AUTHORITY].replace(FRONT.encode(), BACK.encode())),
            ("production-image-authority.env", self.files[proof.AUTHORITY] + b"extra=value\n"),
            ("candidate-receipt.sha256", b""),
            (".release-files.sha256", self.files[proof.LIST] + b"\n"),
            (".release-source-sha", b"wrong"),
            ("release-manifest.env", self.files[proof.MANIFEST].replace(b"nginx:", b"other:")),
            (".activated", b""),
            ("../unsafe", b""),
        ]:
            with self.subTest(name=name):
                self.check(self.files | {name: data})
        self.check({k: v for k, v in self.files.items() if k != proof.RECEIPT})

    def test_modified_candidate_with_recomputed_checksums(self):
        for key, value in [
            ("schema_version", True), ("workflow_run_id", 124), ("workflow_run_attempt", True),
            ("source_ci_run_attempt", 2), ("prepared_at", "2026-02-30T12:00:00Z"),
            ("image_digests", {}), ("release_manifest_sha256", "0" * 64),
        ]:
            with self.subTest(key=key):
                receipt = encode(json.loads(self.files[proof.RECEIPT]) | {key: value})
                new_hash = proof.digest(receipt)
                meta = json.loads(self.files["provenance.json"])
                self.check(self.files | {
                    proof.RECEIPT: receipt, proof.RECEIPT_SUM: inventory({proof.RECEIPT: new_hash}),
                    "provenance.json": encode(meta | {"candidate_receipt_sha256": new_hash}),
                })

    def test_duplicate_or_symlink_member(self):
        symlink = zipfile.ZipInfo("link")
        symlink.external_attr = 0o120777 << 16
        for extra in (proof.RECEIPT, symlink):
            with self.subTest(extra=extra):
                self.check(self.files, extra=extra)

    def test_missing_or_modified_source_archive(self):
        self.archive.write_bytes(b"fake")
        self.check(self.files)
        self.archive.unlink()
        self.check(self.files)

    def test_tar_integrity_even_if_outer_digest_matches(self):
        link = tarfile.TarInfo("link")
        link.type = tarfile.SYMTYPE
        link.linkname = "script"
        for raw in [
            package(SHA, TREE, mode=0o644), package(SHA, TREE, mode=0o777),
            package(SHA, TREE, extra=link), package(SHA, TREE, extra=tarfile.TarInfo("script")),
            package(SHA, TREE, extra=tarfile.TarInfo("../escape")),
            package("b" * 40, TREE), package(SHA, TREE) + b"junk",
        ]:
            self.archive.write_bytes(raw)
            with self.assertRaises(ValueError):
                verify_source_archive(self.archive, proof.digest(raw), TREE, SHA, inventory(TREE.hashes))

    def test_historical_mode_cannot_accept_an_original_or_override_its_pin(self):
        args = self.args(write_bundle(self.bundle, self.files))
        args[1] = "reconstructed"
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(args), 1)
            self.assertEqual(cli.main(args[:-4] + ["--host-snapshot", str(self.bundle)]), 1)

    def test_invalid_identity(self):
        for values in [(SHA[:8], 1, 1), (SHA, 0, 1), (SHA, 1, -1), (SHA, 1, True)]:
            with self.assertRaises(proof.EvidenceError):
                proof.Identity(*values)


if __name__ == "__main__":
    unittest.main()
