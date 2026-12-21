"""Stage: zero-trust deployment gate (Open Policy Agent).

Collects every piece of evidence the pipeline produced into one input
document and asks OPA (policies/deploy_gate.rego) for a decision.
If the `opa` binary is not installed, an equivalent Python evaluator is used
so the demo still works; CI always uses real OPA (and runs `opa test`).
"""
from __future__ import annotations

import json
import os
import shutil
from datetime import datetime, timezone

from .common import REPORTS, ROOT, SECURITY, log, read_json, run, write_json
from .supplychain import find_typosquats

POLICY_DIR = ROOT / "policies"
BLOCKING = {"critical", "high"}


def build_input(reports_dir=REPORTS) -> dict:
    sbom = read_json(reports_dir / "sbom-summary.json", {}) or {}
    vulns = read_json(reports_dir / "vulns.json", {}) or {}
    triage = read_json(reports_dir / "triage.json", {}) or {}
    dast = read_json(reports_dir / "dast.json", {}) or {}
    iac = read_json(reports_dir / "iac.json", {}) or {}
    sig = read_json(reports_dir / "signature.json", {}) or {}
    exceptions = json.loads((SECURITY / "policy-exceptions.json").read_text())["exceptions"]
    return {
        "artifact": {"name": sig.get("artifact"), "digest": sig.get("signed_digest"),
                     "signature": {k: sig.get(k, False) for k in
                                   ("signature_valid", "trusted_signer", "digest_match")} |
                                  {"sbom_match": sig.get("sbom_match")}},
        "sbom": {"present": bool(sbom), "valid": sbom.get("valid", False),
                 "component_count": sbom.get("component_count", 0),
                 "drift": sbom.get("drift", {"added": [], "removed": [], "changed": []})},
        "vulnerabilities": [{k: v.get(k) for k in ("id", "package", "installed", "fixed_in", "severity")}
                            for v in vulns.get("vulnerabilities", [])],
        "triage": {"items": [{k: t[k] for k in ("rule_id", "file", "line", "verdict", "priority", "reason")}
                             for t in triage.get("sast", [])]},
        "dast": {"confirmed": dast.get("confirmed_vulnerabilities", [])},
        "iac": {"blocking_failures": iac.get("blocking_failures", 0)},
        "supply_chain": {"typosquats": find_typosquats(sbom.get("components", []))},
        "policy": {"exceptions": exceptions},
    }


def _opa_bin():
    return os.environ.get("OPA_BIN") or shutil.which("opa")


def evaluate_opa(inp: dict, opa: str) -> dict:
    path = REPORTS / "gate-input.json"
    path.write_text(json.dumps(inp, indent=2))
    proc = run([opa, "eval", "-f", "json", "-d", str(POLICY_DIR / "deploy_gate.rego"), "-i", str(path),
                "data.supplychain.gate.decision"])
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr)
    val = json.loads(proc.stdout)["result"][0]["expressions"][0]["value"]
    return {"allow": val["allow"], "deny": sorted(val["deny"]), "warn": sorted(val["warn"]), "engine": "opa"}


def evaluate_python(inp: dict) -> dict:
    """Line-for-line mirror of policies/deploy_gate.rego."""
    now = datetime.now(timezone.utc)
    waived = {e["id"] for e in inp["policy"]["exceptions"]
              if datetime.fromisoformat(e["expires"].replace("Z", "+00:00")) > now}
    s = inp["artifact"]["signature"]
    deny, warn = set(), set()
    if not s.get("signature_valid"):
        deny.add("artifact is not signed or the signature is invalid")
    elif not s.get("trusted_signer"):
        deny.add("artifact was signed by an untrusted identity")
    if not s.get("digest_match"):
        deny.add("artifact digest does not match the signed digest (tampering)")
    if s.get("sbom_match") is False:
        deny.add("SBOM does not match the signed SBOM attestation")
    if not inp["sbom"]["present"]:
        deny.add("no SBOM was produced for this artifact")
    elif not inp["sbom"]["valid"]:
        deny.add("SBOM failed CycloneDX validation")
    for v in inp["vulnerabilities"]:
        if v["severity"] in BLOCKING and v["fixed_in"] is not None and v["id"] not in waived:
            deny.add(f"{v['severity'].upper()} {v['id']} in {v['package']}@{v['installed']} "
                     f"(fix available: {v['fixed_in']})")
        if v["severity"] == "medium":
            warn.add(f"medium {v['id']} in {v['package']}@{v['installed']}")
    for t in inp["triage"]["items"]:
        if t["verdict"] == "true_positive" and t["priority"] == "P1":
            deny.add(f"P1 code vulnerability {t['rule_id']} at {t['file']}:{t['line']} ({t['reason']})")
    for d in inp["dast"]["confirmed"]:
        deny.add(f"DAST confirmed exploitable {d['category']} in handler '{d['handler']}'")
    if inp["iac"]["blocking_failures"] > 0:
        deny.add(f"{inp['iac']['blocking_failures']} IaC misconfiguration(s) in enforced Terraform")
    for t in inp["supply_chain"]["typosquats"]:
        deny.add(f"possible typosquatted dependency '{t['package']}' (looks like '{t['looks_like']}')")
    for c in inp["sbom"]["drift"].get("added", []):
        warn.add(f"new dependency since baseline: {c}")
    return {"allow": not deny, "deny": sorted(deny), "warn": sorted(warn), "engine": "python-mirror"}


def run_gate(reports_dir=REPORTS, out_name: str = "gate-decision.json") -> dict:
    inp = build_input(reports_dir)
    write_json("gate-input.json", inp)
    opa = _opa_bin()
    decision = evaluate_opa(inp, opa) if opa else evaluate_python(inp)
    decision["typosquats"] = inp["supply_chain"]["typosquats"]
    write_json(out_name, decision)
    verdict = "ALLOW ✅" if decision["allow"] else f"DENY ⛔ ({len(decision['deny'])} reasons)"
    log("GATE", f"deployment decision: {verdict} [{decision['engine']}]")
    return decision
