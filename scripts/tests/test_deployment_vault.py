"""No live GitHub, production, or private deployment data is needed."""

import json
import os
from pathlib import Path
import sys
from unittest.mock import patch
import zipfile

import pytest

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "ci")]
try:
    import deployment_evidence as ev
    import deployment_vault as vault
    import test_deployment_evidence as fixture
finally:
    del sys.path[:2]


@pytest.fixture(scope="module")
def sample(tmp_path_factory):
    root = tmp_path_factory.mktemp("inputs")
    sha = ev._git("rev-parse", "HEAD").decode().strip()
    tree = ev.source_tree(sha)
    base = ev._git("-c", "tar.umask=0022", "archive", "--format=tar", sha)
    raw = fixture.package(sha, tree, initial=base)
    data = fixture.original(sha, tree, raw)
    proof, archive = root / "proof.zip", root / "candidate.tar.gz"
    pin = fixture.write_bundle(proof, data)
    archive.write_bytes(raw)
    original = (vault.FULL, {p.name:p for p in (proof,archive)}, {proof.name:pin})
    paths = {}
    for filename, key in [("candidate-receipt.zip", ev.RECEIPT),
                          ("production-image-authority.zip", ev.AUTHORITY)]:
        p = root / filename
        with zipfile.ZipFile(p, "x") as z:
            z.writestr(key, data[key])
        paths[filename] = p
    partial = (vault.PARTIAL, paths, {k:ev.digest(p.read_bytes()) for k,p in paths.items()})
    return ev.Identity(sha,123,1), partial, original


@pytest.fixture
def store(tmp_path):
    return vault.EvidenceStore.create(tmp_path/"vault")


def test_preserve_readback_restore_and_idempotency(store, sample, tmp_path):
    identity, pair, _ = sample
    first = vault.deposit(store, vault.EMPTY, identity, *pair)
    assert first["incomplete"] == 1 and first["originals"] == 0
    assert not first["approval_issued"] and not first["deployment_authorized"]
    retry = vault.deposit(store, first["head"], identity, *pair)
    assert retry["status"] == "already-stored" and retry["head"] == first["head"]
    with pytest.raises(ev.EvidenceError):
        vault.audit(store, vault.EMPTY)
    target = tmp_path/"readback"
    assert vault.restore(store, first["head"], 1, target)["kind"] == vault.PARTIAL
    assert {p.name:p.read_bytes() for p in target.iterdir()} == {
        n:p.read_bytes() for n,p in pair[1].items()
    }
    with pytest.raises(ev.EvidenceError):
        vault.restore(store, first["head"], 1, target)
    with pytest.raises(ev.EvidenceError):
        vault.restore(store, first["head"], 1, store.root/"records"/"wrong")


def test_full_commit_and_two_records_survive_without_source_repo(store, sample, tmp_path):
    identity, pair, full = sample
    a = vault.deposit(store, vault.EMPTY, identity, *pair)
    b = vault.deposit(store, a["head"], identity, *full)
    assert (b["count"], b["originals"], b["incomplete"]) == (2,1,1)
    with pytest.raises(ev.EvidenceError):
        vault.audit(store, a["head"])
    assert list(map(json.loads, store.entries()))[1]["previous_sha256"] == a["head"]
    target = tmp_path / "recovered"
    # No source .git directory is available to the verifier after archival.
    with patch.object(ev, "ROOT", tmp_path):
        assert vault.audit(store,b["head"])["status"] == "readback-complete"
        assert vault.restore(store,b["head"],2,target)["kind"] == vault.FULL
    assert (target/"commit.pack").read_bytes().startswith(b"PACK")
    for name, path in full[1].items():
        assert (target/name).read_bytes() == path.read_bytes()
    assert vault.deposit(store,b["head"],identity,*full)["status"] == "already-stored"
    assert len(list(store.entries())) == 2


def test_modified_or_missing_evidence_is_never_accepted(store, sample, tmp_path):
    identity, pair, full = sample
    _, paths, pins = full
    altered = tmp_path/"damaged"
    altered.write_bytes(paths["candidate.tar.gz"].read_bytes()[:-1])
    with pytest.raises(ev.EvidenceError):
        vault.deposit(store,vault.EMPTY,identity,vault.FULL,paths|{"candidate.tar.gz":altered},pins)
    with pytest.raises(ev.EvidenceError):
        vault.deposit(store,vault.EMPTY,identity,vault.FULL,paths,{"proof.zip":"0"*64})
    with pytest.raises(ev.EvidenceError):
        vault.deposit(store,vault.EMPTY,identity,vault.FULL,pair[1],pair[2])
    with pytest.raises(ev.EvidenceError):
        vault.deposit(store,vault.EMPTY,ev.Identity(identity.sha,123,2),*pair)
    assert not list(store.entries()) and not list((store.root/"objects").iterdir())


def test_same_identity_different_bytes_and_interrupted_writes(store, sample, tmp_path):
    identity, pair, _ = sample
    with patch.object(store,"append",side_effect=ev.EvidenceError("interrupted")):
        with pytest.raises(ev.EvidenceError):
            vault.deposit(store,vault.EMPTY,identity,*pair)
    assert not list(store.entries())
    head = vault.deposit(store,vault.EMPTY,identity,*pair)["head"]
    alternate = tmp_path/"alternate"
    alternate.write_bytes(b"changed")
    name = "candidate-receipt.zip"
    with pytest.raises(ev.EvidenceError, match="Different bytes"):
        vault.deposit(store,head,identity,pair[0],pair[1]|{name:alternate},
                      pair[2]|{name:ev.digest(b"changed")})
    assert vault.audit(store,head)["count"] == 1


@pytest.mark.parametrize("damage", ["truncate", "rewrite", "corrupt", "missing"])
def test_external_checkpoint_detects_owner_changes(store, sample, damage):
    identity, pair, _ = sample
    head = vault.deposit(store,vault.EMPTY,identity,*pair)["head"]
    record = store.root/"records"/"000000000001.json"
    obj = next((store.root/"objects").iterdir())
    affected = record if damage in {"truncate","rewrite"} else obj
    if damage in {"truncate","missing"}:
        affected.unlink()
    else:
        affected.chmod(0o600)
        affected.write_bytes(affected.read_bytes().replace(b"2026",b"2025")+b" ")
        affected.chmod(0o400)
    with pytest.raises(ev.EvidenceError):
        vault.audit(store, head)
    with pytest.raises(ev.EvidenceError):
        vault.deposit(store,head,identity,*pair)


def test_replica_only_accepts_verified_prefix(store, sample, tmp_path):
    identity, pair, full = sample
    replica = vault.EvidenceStore.create(tmp_path/"replica")
    a = vault.deposit(store,vault.EMPTY,identity,*pair)["head"]
    assert vault.replicate(store,a,replica,vault.EMPTY)["head"] == a
    b = vault.deposit(store,a,identity,*full)["head"]
    with pytest.raises(ev.EvidenceError):
        vault.replicate(store,b,replica,vault.EMPTY)
    with pytest.raises(ev.EvidenceError):
        vault.replicate(replica,a,store,b)
    with pytest.raises(ev.EvidenceError):
        vault.replicate(store,b,store,b)
    assert vault.replicate(store,b,replica,a)["head"] == b
    assert list(replica.entries()) == list(store.entries())
    assert vault.audit(replica,b)["originals"] == 1
    assert not any(os.path.samefile(p,store.root/"objects"/p.name)
                   for p in (replica.root/"objects").iterdir())


def test_inspect_interrupted_record_cannot_approve_or_advance(store, sample):
    identity, pair, _ = sample
    saved = vault.deposit(store,vault.EMPTY,identity,*pair)
    pending = vault.inspect_pending(store,vault.EMPTY)
    assert pending["status"] == "requires-independent-review"
    assert "head" not in pending and pending["unconfirmed_head"] == saved["head"]
    assert pending["last_record"]["objects"] == pair[2]
    assert not pending["approval_issued"]
    with pytest.raises(ev.EvidenceError):
        vault.inspect_pending(store,saved["head"])
    with pytest.raises(ev.EvidenceError):
        vault.audit(store,vault.EMPTY)


def test_full_proof_never_supersedes_a_contradictory_receipt(store, sample, tmp_path):
    identity, pair, full = sample
    name = "candidate-receipt.zip"
    receipt = tmp_path / name
    with zipfile.ZipFile(pair[1][name]) as z:
        obj = json.loads(z.read(ev.RECEIPT))
    obj["release_manifest_sha256"] = "b"*64
    with zipfile.ZipFile(receipt,"x") as z:
        z.writestr(ev.RECEIPT, fixture.encode(obj))
    partial = vault.deposit(store,vault.EMPTY,identity,vault.PARTIAL,pair[1]|{name:receipt},
                            pair[2]|{name:ev.digest(receipt.read_bytes())})
    with pytest.raises(ev.EvidenceError,match="Conflicting receipt"):
        vault.deposit(store,partial["head"],identity,*full)
    assert vault.audit(store,partial["head"])["originals"] == 0
    assert len(list((store.root/"objects").iterdir())) == 2
