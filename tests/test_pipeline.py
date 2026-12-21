"""Tests for the DevSecOps toolkit itself."""
import json
from types import SimpleNamespace

import pytest

from devsecops import policy, sbom, signing, supplychain, vulnscan
from devsecops.common import ROOT
from devsecops.dast import generator
from devsecops.iac import scan_builtin
from devsecops.triage import heuristics, llm, tools
from devsecops.triage.agent import run_triage


def finding(rule, file, line, sev="medium"):
    return {"id": "T-1", "rule_id": rule, "rule_name": rule, "title": "t", "severity": sev,
            "confidence": "high", "file": file, "line": line, "code": "", "cwe": None}


def line_of(file, needle):
    for i, text in enumerate((ROOT / file).read_text().splitlines(), start=1):
        if needle in text:
            return i
    raise AssertionError(needle)


# ---------------------------------------------------------------- triage agent
def test_sqli_is_true_positive_p1():
    r = heuristics.triage_finding(finding("B608", "app/main.py", line_of("app/main.py", "query = \"SELECT")))
    assert r["verdict"] == "true_positive" and r["priority"] == "P1"
    assert any(step["tool"] == "user_input_flow" for step in r["trace"])


def test_field_name_password_is_false_positive():
    r = heuristics.triage_finding(finding("B105", "app/utils.py", line_of("app/utils.py", "PASSWORD_FIELD =")))
    assert r["verdict"] == "false_positive"


def test_real_secret_is_true_positive():
    r = heuristics.triage_finding(finding("B105", "app/main.py", line_of("app/main.py", "SECRET_KEY")))
    assert r["verdict"] == "true_positive"


def test_asserts_in_tests_are_filtered():
    r = heuristics.triage_finding(finding("B101", "app/tests/test_app.py", 15, "low"))
    assert r["verdict"] == "false_positive"


def test_agent_learns_from_feedback(tmp_path, monkeypatch):
    monkeypatch.setattr(tools, "FEEDBACK_FILE", tmp_path / "fb.json")
    f = finding("B324", "app/main.py", line_of("app/main.py", "hashlib.md5"))
    assert heuristics.triage_finding(f)["verdict"] == "true_positive"
    tools.record_feedback(f, "false_positive", "accepted risk for demo")
    r = heuristics.triage_finding(f)
    assert r["verdict"] == "false_positive" and "analyst feedback" in r["reason"]


def test_dependency_priority_uses_reachability():
    vulns = [{"id": "A", "package": "flask", "installed": "1", "fixed_in": "2", "severity": "high"},
             {"id": "B", "package": "urllib3", "installed": "1", "fixed_in": "2", "severity": "high"}]
    rep = run_triage([], vulns, use_llm=False)
    by_id = {d["id"]: d for d in rep["dependencies"]}
    assert by_id["A"]["directly_imported"] and not by_id["B"]["directly_imported"]
    assert by_id["A"]["priority"] < by_id["B"]["priority"]  # "P1" < "P2"


class FakeLLM:
    """Mimics the OpenAI client: first asks for a tool, then submits a verdict."""

    def __init__(self):
        self.calls = 0
        self.chat = SimpleNamespace(completions=SimpleNamespace(create=self.create))

    def _msg(self, name, args):
        call = SimpleNamespace(id=f"c{self.calls}", function=SimpleNamespace(name=name, arguments=json.dumps(args)))
        return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content="", tool_calls=[call]))])

    def create(self, **kw):
        self.calls += 1
        if self.calls == 1:
            return self._msg("user_input_flow", {"file": "app/main.py", "line": 60})
        assert kw["messages"][-1]["role"] == "tool"  # tool result was fed back
        return self._msg("submit_verdict", {"verdict": "true_positive", "priority": "P1", "reason": "taint"})


def test_llm_agent_loop_with_fake_client():
    r = llm.triage_finding(finding("B608", "app/main.py", 60), client=FakeLLM(), model="fake")
    assert r["verdict"] == "true_positive" and r["engine"] == "llm:fake"
    assert [t["tool"] for t in r["trace"]] == ["user_input_flow", "submit_verdict"]


# ---------------------------------------------------------------- SBOM & vulns
def test_sbom_is_valid_cyclonedx():
    doc = sbom.generate_builtin(ROOT / "requirements.txt")
    assert sbom.validate(doc) == []
    assert {c["name"] for c in sbom.components_of(doc)} >= {"flask", "requests"}


def test_offline_scan_respects_ranges():
    hits = vulnscan.scan_offline([{"name": "flask", "version": "2.2.2"}, {"name": "flask", "version": "2.2.5"}])
    assert [h["installed"] for h in hits] == ["2.2.2"]


def test_typosquat_detection():
    hits = supplychain.find_typosquats([{"name": "reqeusts", "version": "1"}, {"name": "flask", "version": "1"}])
    assert hits and hits[0]["looks_like"] == "requests"


# ---------------------------------------------------------------- signing
def test_sign_verify_and_tamper(tmp_path):
    art = signing.build_artifact(out=tmp_path / "a.tar.gz")
    again = signing.build_artifact(out=tmp_path / "b.tar.gz")
    assert signing.sha256_file(art) == signing.sha256_file(again), "build must be reproducible"
    bundle = signing.sign(art)
    assert signing.verify(art, bundle)["verified"]
    art.write_bytes(art.read_bytes() + b"x")
    res = signing.verify(art, bundle)
    assert not res["verified"] and not res["digest_match"]


# ---------------------------------------------------------------- policy gate
CLEAN = {
    "artifact": {"signature": {"signature_valid": True, "trusted_signer": True, "digest_match": True,
                               "sbom_match": True}},
    "sbom": {"present": True, "valid": True, "drift": {"added": []}},
    "vulnerabilities": [], "triage": {"items": []}, "dast": {"confirmed": []},
    "iac": {"blocking_failures": 0}, "supply_chain": {"typosquats": []}, "policy": {"exceptions": []},
}


def test_gate_allows_clean_and_denies_high_cve():
    assert policy.evaluate_python(CLEAN)["allow"]
    bad = json.loads(json.dumps(CLEAN))
    bad["vulnerabilities"] = [{"id": "CVE-1", "package": "x", "installed": "1", "fixed_in": "2", "severity": "high"}]
    assert not policy.evaluate_python(bad)["allow"]


@pytest.mark.skipif(not (policy._opa_bin()), reason="opa binary not installed")
def test_python_mirror_matches_opa():
    bad = json.loads(json.dumps(CLEAN))
    bad["artifact"]["signature"]["digest_match"] = False
    bad["supply_chain"]["typosquats"] = [{"package": "reqeusts", "looks_like": "requests"}]
    bad["sbom"]["drift"]["added"] = ["reqeusts@1"]
    py, opa = policy.evaluate_python(bad), policy.evaluate_opa(bad, policy._opa_bin())
    assert (py["allow"], py["deny"], py["warn"]) == (opa["allow"], opa["deny"], opa["warn"])


# ---------------------------------------------------------------- DAST & IaC
def test_dast_discovers_routes_and_categories():
    routes = {r["path"]: r for r in generator.discover_routes("app/main.py")}
    assert routes["/products/search"]["categories"] == ["sqli"]
    assert routes["/download"]["params"] == ["file"]
    assert "xss" in routes["/greet"]["categories"]


def test_builtin_iac_scanner():
    assert scan_builtin("iac/terraform") == []
    ids = {f["check_id"] for f in scan_builtin("iac/insecure-examples")}
    assert {"CKV_AWS_20", "CKV_AWS_24", "CKV_AWS_17"} <= ids


def test_redteam_blocks_everything():
    from devsecops.redteam import run_redteam

    rep = run_redteam()
    assert rep["blocked"] == rep["total"] == 4
