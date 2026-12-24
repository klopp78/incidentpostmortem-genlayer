import datetime
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
import pytest
from gltest.direct import VMContext, deploy_contract

ROOT = Path(__file__).resolve().parents[1]
OWNER, PUBLISHER, OUTSIDER = ["0x" + c * 40 for c in "123"]
NOW = 1796256000

PM_TEXT = (ROOT / "examples/postmortem_v1.md").read_text(encoding="utf-8")
EV_TEXT = (ROOT / "examples/telemetry_evidence.json").read_text(encoding="utf-8")
ADD_TEXT = (ROOT / "examples/addendum_v2.md").read_text(encoding="utf-8")

PM_URL = "https://raw.githubusercontent.com/klopp78/incidentpostmortem-genlayer/main/examples/postmortem_v1.md"
EV_URL = "https://raw.githubusercontent.com/klopp78/incidentpostmortem-genlayer/main/examples/telemetry_evidence.json"
ADD_URL = "https://raw.githubusercontent.com/klopp78/incidentpostmortem-genlayer/main/examples/addendum_v2.md"

CRITERIA = json.dumps([
    {"id": "timeline", "requirement": "Includes exact UTC incident start, mitigation, and recovery timestamps."},
    {"id": "remediation", "requirement": "Lists concrete action items with owners and due dates."},
])


def sha(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def warp(vm, stamp):
    import genlayer as gl
    date = datetime.datetime.fromtimestamp(stamp, datetime.timezone.utc).isoformat()
    vm.warp(date)
    gl.message.datetime = date


@pytest.fixture
def env():
    vm = VMContext()
    with vm.activate():
        c = deploy_contract(ROOT / "contracts/incident_postmortem_gate.py", vm)
        from genlayer import Address
        vm.sender = Address(OWNER)
        warp(vm, NOW)
        yield vm, c


def mock_web(monkeypatch, mapping):
    import genlayer as gl

    def fake_get(url):
        if url not in mapping:
            raise RuntimeError("not_found")
        status, body = mapping[url]
        return SimpleNamespace(status=status, body=body.encode("utf-8"))

    monkeypatch.setattr(gl.nondet.web, "get", fake_get)


def setup_postmortem(vm, c):
    from genlayer import Address
    vm.sender = Address(OWNER)
    rid = c.register_rubric("GatewayRPC", CRITERIA, 3600)
    vm.sender = Address(PUBLISHER)
    warp(vm, NOW + 10)
    pid = c.submit_postmortem(rid, "INC-2026-12-01", PM_URL, sha(PM_TEXT), EV_URL, sha(EV_TEXT))
    return rid, pid


def test_full_lifecycle_audit_appeal_reaudit_finalize(env, monkeypatch):
    vm, c = env
    from genlayer import Address
    import genlayer as gl

    assert c.get_version() == "incidentpostmortem.v1"
    rid, pid = setup_postmortem(vm, c)

    mock_web(monkeypatch, {
        PM_URL: (200, PM_TEXT),
        EV_URL: (200, EV_TEXT),
        ADD_URL: (200, ADD_TEXT),
    })

    responses = iter([
        json.dumps({
            "passed": False,
            "findings": [
                {"id": "timeline", "met": True, "quote": "04:10 UTC and 04:24 UTC", "rationale": "Window matches telemetry."},
                {"id": "remediation", "met": False, "quote": "We will review pool settings next sprint.", "rationale": "No owner or due date."},
            ],
        }),
        json.dumps({
            "passed": True,
            "findings": [
                {"id": "timeline", "met": True, "quote": "04:16 UTC pool limit raised", "rationale": "Full mitigation timeline given."},
                {"id": "remediation", "met": True, "quote": "@infra-oncall, due: 2026-12-05", "rationale": "Concrete owners and due dates."},
            ],
        }),
    ])
    monkeypatch.setattr(gl.nondet, "exec_prompt", lambda prompt, **kw: next(responses))

    aid1 = c.audit_postmortem(pid)
    pm1 = json.loads(c.get_postmortem(pid))
    assert pm1["status"] == "audited"
    assert json.loads(c.get_audit(aid1))["result"]["passed"] is False

    # Outsider cannot appeal; early finalize blocked
    vm.sender = Address(OUTSIDER)
    with pytest.raises(Exception, match="unauthorized_party"):
        c.appeal_audit(pid, ADD_URL, sha(ADD_TEXT), "Unauthorized")
    with pytest.raises(Exception, match="challenge_window_open"):
        c.finalize_postmortem(pid)

    # Publisher appeals with addendum
    vm.sender = Address(PUBLISHER)
    warp(vm, NOW + 60)
    xid = c.appeal_audit(pid, ADD_URL, sha(ADD_TEXT), "Addendum adds mitigation timestamps and owners.")
    assert xid.startswith("ipx_")

    # Double appeal blocked
    with pytest.raises(Exception, match="cannot_appeal"):
        c.appeal_audit(pid, ADD_URL, sha(ADD_TEXT), "Again")

    # Re-audit + permissionless finalize
    aid2 = c.audit_postmortem(pid)
    assert aid2 != aid1
    vm.sender = Address(OUTSIDER)
    tid = c.finalize_postmortem(pid)
    att = json.loads(c.get_attestation(tid))
    assert att["passed"] is True
    assert json.loads(c.get_postmortem(pid))["status"] == "finalized"
    assert json.loads(c.list_attestations(0, 10))["total"] == 1


def test_sha256_mismatch_marks_audit_failed_without_llm(env, monkeypatch):
    vm, c = env
    import genlayer as gl
    _, pid = setup_postmortem(vm, c)
    mock_web(monkeypatch, {
        PM_URL: (200, PM_TEXT + "\nTAMPERED"),
        EV_URL: (200, EV_TEXT),
    })
    monkeypatch.setattr(gl.nondet, "exec_prompt", lambda *a, **kw: (_ for _ in ()).throw(AssertionError("LLM should not run on hash mismatch")))

    aid = c.audit_postmortem(pid)
    audit = json.loads(c.get_audit(aid))
    assert audit["result"]["passed"] is False
    assert "sha256_mismatch" in audit["result"]["findings"][0]["quote"]


def test_finalize_after_expired_window_without_appeal(env, monkeypatch):
    vm, c = env
    import genlayer as gl
    _, pid = setup_postmortem(vm, c)
    mock_web(monkeypatch, {PM_URL: (200, PM_TEXT), EV_URL: (200, EV_TEXT)})
    monkeypatch.setattr(gl.nondet, "exec_prompt", lambda *a, **kw: json.dumps({
        "passed": False,
        "findings": [
            {"id": "timeline", "met": True, "quote": "04:10 UTC", "rationale": "Present."},
            {"id": "remediation", "met": False, "quote": "next sprint", "rationale": "Vague."},
        ],
    }))
    c.audit_postmortem(pid)
    warp(vm, NOW + 4000)
    with pytest.raises(Exception, match="challenge_window_expired"):
        c.appeal_audit(pid, ADD_URL, sha(ADD_TEXT), "Too late")
    tid = c.finalize_postmortem(pid)
    assert json.loads(c.get_attestation(tid))["passed"] is False


def test_input_validation_guards(env):
    vm, c = env
    with pytest.raises(Exception, match="invalid_criteria_count"):
        c.register_rubric("Svc", json.dumps([{"id": "only1", "requirement": "x"}]), 3600)
    with pytest.raises(Exception, match="invalid_challenge_window"):
        c.register_rubric("Svc", CRITERIA, 10)
    rid = c.register_rubric("Svc", CRITERIA, 3600)
    with pytest.raises(Exception, match="invalid_https_url"):
        c.submit_postmortem(rid, "INC-1", "http://insecure.example/pm.md", sha("a"), EV_URL, sha("b"))
    with pytest.raises(Exception, match="invalid_sha256"):
        c.submit_postmortem(rid, "INC-1", PM_URL, "badhash", EV_URL, sha("b"))
