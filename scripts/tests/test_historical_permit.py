"""Disposable operator and unrelated keys. No SSH, Docker or GitHub service."""
import os
import subprocess
import sys
from pathlib import Path
from unittest.mock import Mock, patch

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts/ci"))
try:
    import historical_permit as gate
    from deployment_evidence import EvidenceError, Identity, digest, document
    from deployment_reconstruction import CURRENT, PREVIOUS
    from deployment_vault import encode
finally:
    sys.path.pop(0)


def keygen(directory, *args, raw=b""):
    return subprocess.run(["/usr/bin/ssh-keygen", *args], input=raw,
                          cwd=directory, env={}, check=True, timeout=10, capture_output=True).stdout


@pytest.fixture(scope="module")
def keys(tmp_path_factory):
    path = tmp_path_factory.mktemp("signers")
    data = {}
    for role, name in (("operator", "alice"), ("wrong", "bob")):
        keygen(path, "-q", "-t", "ed25519", "-C", "", "-N", "", "-f", role)
        data[role] = {"login": name, "key": (path / (role+".pub")).read_text().strip()}
    return path, {**gate.CONTEXT, "enabled": True, "operator": data["operator"]}


@pytest.fixture
def case(keys, monkeypatch):
    path, config = keys
    policy = encode(config)
    facts = {
        "target_sha": PREVIOUS, "source_ci_run_id": 1234, "source_ci_run_attempt": 1,
        "database_revision": "c"*12, "activation_request_id": "activation-123",
        "activation_receipt_sha256": "1"*64, "manifest_sha256": "2"*64,
        "candidate_receipt_sha256": "3"*64, "package_sha256": "4"*64,
        "image_digests": {key: "sha256:" + str(i)*64 for i, key in enumerate(("frontend","backend","nginx"))},
        "evidence_sha256": "5"*64, "original_archive_verified": False,
        "original_ci_artifacts_available": False,
    }
    monkeypatch.setattr(gate, "now", lambda: 1_800_000_000)
    monkeypatch.setattr(gate, "descendant", lambda older, newer: True)
    monkeypatch.setattr(gate, "FACT_PINS", {PREVIOUS: digest(encode(facts))})
    monkeypatch.setattr(gate, "ACTIVE_PIN", "9"*64)
    statement = gate.draft(policy, facts, "a"*40, CURRENT, "9"*64)
    signature = keygen(path, "-Y", "sign", "-f", "operator", "-n", gate.NAMESPACE,
                       raw=encode(statement)).decode()
    return policy, {"statement": statement, "signature": signature}


def verify(case):
    policy, envelope = case
    return gate.verify(policy, envelope, "a"*40, "alice", Identity(PREVIOUS, 1234, 1))


def test_dedicated_signature_binds_immutable_ticket(case):
    statement = verify(case)
    assert statement == case[1]["statement"]
    assert gate.request_id(statement) == "history-" + digest(encode(statement))


def test_production_policy_rejects_fixture_signature(case):
    with pytest.raises(EvidenceError):
        verify((gate.POLICY.read_bytes(), case[1]))


def test_disabled_policy_refuses_enrollment():
    with pytest.raises(EvidenceError, match="Historical exception disabled"):
        gate.operator(encode({**gate.CONTEXT, "enabled": False, "operator": None}))


def test_operator_policy_uses_an_authorized_deployer_or_is_explicitly_disabled():
    raw = gate.POLICY.read_bytes()
    if document(raw).get("enabled") is False:
        assert document(raw) == {**gate.CONTEXT, "enabled": False, "operator": None}
        return
    person = gate.operator(raw)
    authority = document((ROOT / ".github/production-deploy-authority.json").read_bytes())
    assert person["login"] in authority["authorized_deployers"]


@pytest.mark.parametrize("field,value", [
    ("scope","historical-rehearsal"), ("schema_version",True), ("actor","bob"),
    ("policy_sha256","f"*64), ("main_sha","c"*40), ("target_sha",CURRENT),
    ("active_sha",PREVIOUS), ("active_receipt_sha256","f"*64), ("source_ci_run_attempt",True),
    ("database_revision","b"*12), ("expires_at",1_800_001_801), ("unexpected",False),
    ("original_ci_artifacts_available",True), ("original_archive_verified",True),
    ("package_sha256","e"*64), ("image_digests",{}), ("source_ci_run_id",9),
    ("activation_receipt_sha256","e"*64), ("evidence_sha256","a"*64),
])
def test_even_signed_foreign_or_changed_statement_rejected(case, keys, field, value):
    policy, envelope = case
    envelope["statement"][field] = value
    envelope["signature"] = keygen(keys[0], "-Y", "sign", "-f", "operator", "-n", gate.NAMESPACE,
                                    raw=encode(envelope["statement"])).decode()
    with pytest.raises(EvidenceError):
        verify((policy, envelope))


@pytest.mark.parametrize("bad", ["login","rotated","disabled","missing","test","untrusted","extra","pair"])
def test_wrong_keys_or_signatures_fail(case, keys, bad):
    raw, envelope = case
    policy = document(raw)
    if bad == "login":
        policy["operator"]["login"] = "bob"
    elif bad == "rotated":
        policy["operator"]["key"] = (keys[0]/"wrong.pub").read_text().strip()
    elif bad == "disabled":
        policy["enabled"] = False
    elif bad == "missing":
        del envelope["signature"]
    elif bad == "pair":
        envelope["intake"] = envelope.pop("signature")
        envelope["reviewer"] = envelope["intake"]
    elif bad == "extra":
        envelope["extra"] = True
    elif bad == "test":
        envelope["signature"] = keygen(keys[0], "-Y", "sign", "-f", "operator",
            "-n", "physarchive-offline-review-v1", raw=encode(envelope["statement"])).decode()
    else:
        envelope["signature"] = keygen(keys[0], "-Y", "sign", "-f", "wrong", "-n", gate.NAMESPACE,
                                       raw=encode(envelope["statement"])).decode()
    with pytest.raises(EvidenceError):
        verify((encode(policy), envelope))


@pytest.mark.parametrize("delta", [-1, 1800, 3600])
def test_not_yet_valid_or_expired(case, monkeypatch, delta):
    monkeypatch.setattr(gate, "now", lambda: 1_800_000_000 + delta)
    with pytest.raises(EvidenceError):
        verify(case)


def test_newer_active_requires_separate_draft_and_ancestry(case, monkeypatch):
    raw, envelope = case
    facts = {k: envelope["statement"][k] for k in gate.FACT_FIELDS}
    facts["target_sha"] = CURRENT
    monkeypatch.setattr(gate, "FACT_PINS", {CURRENT: digest(encode(facts))})
    for active in (CURRENT, PREVIOUS):
        with pytest.raises(EvidenceError):
            gate.draft(raw, facts, "a"*40, active, "9"*64)
    result = gate.draft(raw, facts, "a"*40, "b"*40, "9"*64)
    assert result["target_sha"] == CURRENT
    monkeypatch.setattr(gate, "descendant", lambda *_: False)
    with pytest.raises(EvidenceError):
        gate.draft(raw, facts, "a"*40, "b"*40, "9"*64)


def test_workflow_never_falls_back():
    source = (ROOT/".github/workflows/rollback-production.yml").read_text()
    workflow = yaml.load(source, Loader=yaml.BaseLoader)
    inputs = workflow["on"]["workflow_dispatch"]["inputs"]
    assert set(inputs) == {"target_sha", "evidence_source"}
    assert inputs["evidence_source"]["default"] == "github-original"
    assert inputs["evidence_source"]["options"] == ["github-original", "historical-exception"]
    before = workflow["jobs"]["authority"]["steps"]
    after = workflow["jobs"]["rollback"]["steps"]
    for step in before:
        if "download-artifact@" in step.get("uses", "") or step.get("id") == "artifacts":
            assert step["if"] == "inputs.evidence_source == 'github-original'"
    assert any("historical_permit.py authorize" in step.get("run","") for step in before)
    runs = "\n".join(step.get("run","") for step in after)
    assert runs.index("historical_permit.py authorize") < runs.index("install -d -m 700")
    assert runs.index("historical-check ") < runs.index("rollback-preflight ")
    assert runs.index("rollback-preflight ") < runs.index("historical_permit.py final")
    assert runs.index("historical_permit.py final") < runs.index("historical-start ")
    assert "continue-on-error" not in source
    assert "|| true" not in source
    uploads = {step["if"]: step["with"]["path"] for step in after
               if "upload-artifact@" in step.get("uses", "")}
    assert uploads == {
        "inputs.evidence_source == 'github-original'": "${{ runner.temp }}/production-rollback-receipt.json",
        "inputs.evidence_source == 'historical-exception'": "${{ runner.temp }}/historical-rollback-summary.json",
    }


@pytest.fixture
def run_context(case, monkeypatch, tmp_path):
    policy, envelope = case
    stmt = envelope["statement"]
    path = tmp_path / "policy"
    path.write_bytes(policy)
    monkeypatch.setattr(gate, "POLICY", path)
    monkeypatch.setattr(gate, "verify_main_full", Mock())
    monkeypatch.setattr(gate, "authorize_production_deploy", Mock())
    with patch.dict(os.environ, {
        "GITHUB_REPOSITORY": gate.REPOSITORY, "GITHUB_REPOSITORY_ID": str(gate.EXPECTED_REPOSITORY_ID),
        "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_REF": "refs/heads/main",
        "GITHUB_WORKFLOW_REF": f"{gate.REPOSITORY}/.github/workflows/rollback-production.yml@refs/heads/main",
        "GITHUB_REF_PROTECTED": "True", "GITHUB_ACTOR": "Alice", "GITHUB_TRIGGERING_ACTOR": "alice",
        "GITHUB_RUN_ATTEMPT": "1", "GITHUB_RUN_ID": "12345", "GITHUB_SHA": stmt["main_sha"],
        "GITHUB_WORKFLOW_SHA": stmt["main_sha"], "GITHUB_TOKEN": "synthetic",
        "GITHUB_OUTPUT": str(tmp_path / "outputs"), "RUNNER_TEMP": str(tmp_path),
        "SOURCE_RUN": "1234", "SOURCE_ATTEMPT": "1", "TARGET_SHA": PREVIOUS,
        "HISTORICAL_APPROVAL": encode(envelope).decode(), "EVIDENCE_SOURCE": "historical-exception",
    }, clear=True):
        yield stmt


def host_files(stmt):
    revision = stmt["database_revision"]
    return {
        "production-status.json": {"schema_version": 1, "active": {
            "schema_version": 1, "active_sha": CURRENT, "previous_active_sha": PREVIOUS,
            "database_revision": revision, "receipt_sha256": stmt["active_receipt_sha256"],
        }},
        "historical-check.json": {"schema_version": 1, "request_id": gate.request_id(stmt),
                                  "outcome": "historical-match"},
        "historical-observe.json": {
            "schema_version": 1, "current_active_sha": CURRENT, "failed_stage": None,
            "expected_revision": revision, "db_current_revision": revision,
            "migration_delta": 0, "schema_match": True,
        },
        "rollback-preflight.json": {
            "schema_version": 1, "current_active_sha": CURRENT, "target_sha": PREVIOUS,
            "database_revision": revision, "outcome": "rollback-eligible",
            "manifest_sha256": stmt["manifest_sha256"],
            "candidate_receipt_sha256": stmt["candidate_receipt_sha256"],
        },
    }


def set_expected(stmt):
    os.environ.update(EXPECTED_TICKET=gate.request_id(stmt), EXPECTED_MANIFEST=stmt["manifest_sha256"],
                      EXPECTED_RECEIPT=stmt["candidate_receipt_sha256"])


def test_dispatch_binds_each_gate(run_context, tmp_path):
    stmt = run_context
    gate.online("authorize")
    assert (tmp_path/"outputs").read_text().splitlines() == [
        f"ticket={gate.request_id(stmt)}", f"manifest_sha256={stmt['manifest_sha256']}",
        f"candidate_receipt_sha256={stmt['candidate_receipt_sha256']}",
    ]
    set_expected(stmt)
    gate.online("authorize")
    for name, data in host_files(stmt).items():
        (tmp_path/name).write_bytes(encode(data))
    gate.online("host")
    gate.online("final")
    assert gate.verify_main_full.call_count == 3
    gate.authorize_production_deploy.assert_called_once()
    assert gate.authorize_production_deploy.call_args.args[1] == stmt["main_sha"]


@pytest.mark.parametrize("variable,wrong", [
    ("GITHUB_REPOSITORY","another/repository"), ("GITHUB_REPOSITORY_ID","321"),
    ("GITHUB_REF_PROTECTED","false"), ("GITHUB_REF_PROTECTED",""),
    ("GITHUB_EVENT_NAME","pull_request"), ("GITHUB_REF","refs/heads/other"),
    ("GITHUB_WORKFLOW_REF","fork/other"), ("GITHUB_WORKFLOW_SHA","c"*40), ("GITHUB_RUN_ATTEMPT","2"),
    ("GITHUB_TRIGGERING_ACTOR","bob"), ("TARGET_SHA",CURRENT), ("SOURCE_ATTEMPT","2"),
    ("SOURCE_RUN","3333"), ("EXPECTED_TICKET",""), ("EXPECTED_RECEIPT","d"*64),
    ("EXPECTED_MANIFEST","f"*64), ("HISTORICAL_APPROVAL",""), ("EVIDENCE_SOURCE","github-original"),
])
def test_foreign_or_replayed_dispatch_fails_before_live_checks(run_context, variable, wrong):
    set_expected(run_context)
    os.environ[variable] = wrong
    with pytest.raises(EvidenceError):
        gate.online("authorize")
    gate.verify_main_full.assert_not_called()


@pytest.mark.parametrize("name,field,value", [
    ("production-status","active",{}), ("historical-observe","migration_delta",False),
    ("historical-observe","schema_match",1), ("historical-observe","db_current_revision",None),
    ("historical-observe","failed_stage","failed"), ("historical-check","request_id","history-"+"1"*64),
    ("rollback-preflight","database_revision","a"*12), ("rollback-preflight","current_active_sha",PREVIOUS),
    ("rollback-preflight","candidate_receipt_sha256","6"*64), ("rollback-preflight","extra",None),
])
def test_live_host_drift_blocks_final(run_context, tmp_path, name, field, value):
    set_expected(run_context)
    files = host_files(run_context)
    files[name+".json"][field] = value
    for filename, data in files.items():
        (tmp_path/filename).write_bytes(encode(data))
    with pytest.raises(EvidenceError):
        gate.online("final")
    gate.authorize_production_deploy.assert_not_called()


def test_expiry_while_rechecking_source(run_context, monkeypatch):
    def expire(*_):
        monkeypatch.setattr(gate, "now", lambda: run_context["expires_at"])
    gate.verify_main_full.side_effect = expire
    with pytest.raises(EvidenceError):
        gate.online("authorize")
    assert not Path(os.environ["GITHUB_OUTPUT"]).exists()


@pytest.mark.parametrize("phase", ["finalized", "finalized-recovery"])
def test_result_must_bind_receipt_terminal_request_and_ledger(run_context, phase, tmp_path, monkeypatch):
    stmt = run_context
    set_expected(stmt)
    ticket = gate.request_id(stmt)
    common = dict(schema_version=1, request_id=ticket, target_sha=PREVIOUS, previous_active_sha=CURRENT,
                  source_ci_run_id=1234, source_ci_run_attempt=1)
    receipt = encode(dict(**common, kind="production-rollback", outcome="rolled-back",
        activation_workflow_run_id=12345, activation_workflow_run_attempt=1,
        github_environment="production", resulting_active_sha=PREVIOUS, rollback_from_sha=CURRENT,
        rollback_to_sha=PREVIOUS, database_revision_before="c"*12, database_revision_after="c"*12,
        release_manifest_sha256=stmt["manifest_sha256"], candidate_receipt_sha256=stmt["candidate_receipt_sha256"],
        image_digests=stmt["image_digests"], migration_risk_class=0, health_outcome="green",
        critical_error_count=0, restart_stability="stable"))
    state = dict(**common, state="ROLLED_BACK", phase=phase, operation="rollback", failure=None,
                 workflow_run_id=12345, workflow_run_attempt=1, receipt_sha256=digest(receipt))
    ledger = dict(schema_version=1, active_sha=PREVIOUS, previous_active_sha=CURRENT,
                  receipt_sha256=digest(receipt), activation_request_id=ticket, database_revision="c"*12,
                  manifest_sha256=stmt["manifest_sha256"])
    (tmp_path/"rollback-state.json").write_bytes(encode(state))
    (tmp_path/"production-rollback-receipt.json").write_bytes(receipt)
    (tmp_path/"rollback-after.json").write_bytes(encode({"active": ledger}))
    monkeypatch.setattr(gate, "now", lambda: stmt["expires_at"] + 3600)
    gate.online("result")
    gate.verify_main_full.assert_not_called()
    public = document((tmp_path/"historical-rollback-summary.json").read_bytes())
    assert public == dict(schema_version=1, kind="historical-rollback-summary", workflow_run_id=12345,
                          workflow_run_attempt=1, target_sha=PREVIOUS, request_id=ticket,
                          receipt_sha256=digest(receipt), outcome="rolled-back")
    for bad in ({"phase":"prepared"}, {"workflow_run_id":2}, {"state":"ACTIVE"}):
        with pytest.raises(EvidenceError):
            gate.check_result(stmt, state | bad, receipt, ledger, 12345)
    with pytest.raises(EvidenceError):
        gate.check_result(stmt, state, receipt, ledger | {"active_sha": CURRENT}, 12345)
    with pytest.raises(EvidenceError):
        gate.check_result(stmt, state, receipt+b"\n", ledger, 12345)
