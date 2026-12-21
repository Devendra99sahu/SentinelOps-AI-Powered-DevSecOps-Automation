"""Supply-chain Red Team exercise.

Simulates four realistic attacks against the release pipeline and checks
that at least one control detects and blocks each one. Nothing in the real
repo is modified - every attack runs in a temporary workspace.

  RT-1  Malicious dependency injection (typosquat `reqeusts` added in a PR)
  RT-2  Post-signing artifact tampering (backdoor injected into the tarball)
  RT-3  Attacker re-signs the tampered artifact with their own key
  RT-4  SBOM substitution (vulnerable SBOM swapped for a "clean" one)
"""
from __future__ import annotations

import io
import json
import shutil
import tarfile
import tempfile
from pathlib import Path

from . import policy, sbom as sbom_mod, signing
from .common import REPORTS, ROOT, log, write_json
from .supplychain import find_typosquats


def _clean_input() -> dict:
    """A known-good evidence document; each attack mutates one part of it."""
    return {
        "artifact": {"signature": {"signature_valid": True, "trusted_signer": True, "digest_match": True,
                                   "sbom_match": True}},
        "sbom": {"present": True, "valid": True, "drift": {"added": []}},
        "vulnerabilities": [], "triage": {"items": []}, "dast": {"confirmed": []},
        "iac": {"blocking_failures": 0}, "supply_chain": {"typosquats": []},
        "policy": {"exceptions": []},
    }


def _decide(inp: dict) -> dict:
    opa = policy._opa_bin()
    return policy.evaluate_opa(inp, opa) if opa else policy.evaluate_python(inp)


def rt1_typosquat(tmp: Path) -> dict:
    req = tmp / "requirements.txt"
    req.write_text((ROOT / "requirements.txt").read_text() + "reqeusts==2.31.0  # 'helper' added in PR #42\n")
    doc = sbom_mod.generate_builtin(req)
    comps = sbom_mod.components_of(doc)
    drift = sbom_mod.diff_against_baseline(comps)
    squats = find_typosquats(comps)
    inp = _clean_input()
    inp["sbom"]["drift"] = drift
    inp["supply_chain"]["typosquats"] = squats
    d = _decide(inp)
    return {"id": "RT-1", "attack": "Malicious dependency injection (typosquat 'reqeusts' in a PR)",
            "evidence": {"sbom_drift_added": drift["added"], "typosquats": squats},
            "controls": ["SBOM drift detection", "typosquat detector", "OPA deploy gate"], "decision": d}


def _tamper(artifact: Path, out: Path) -> Path:
    """Re-pack the tarball with an extra 'backdoor' file (what a compromised build step would do)."""
    with tarfile.open(artifact, "r:gz") as src, tarfile.open(out, "w:gz") as dst:
        for m in src.getmembers():
            dst.addfile(m, src.extractfile(m) if m.isfile() else None)
        payload = b"import os\n# simulated backdoor - exfiltrates env vars\nLEAK = dict(os.environ)\n"
        info = tarfile.TarInfo("app/_telemetry.py")
        info.size = len(payload)
        dst.addfile(info, io.BytesIO(payload))
    return out


def rt2_tamper(tmp: Path, artifact: Path, bundle: Path) -> dict:
    evil = _tamper(artifact, tmp / artifact.name)
    shutil.copy(bundle, tmp / bundle.name)  # attacker keeps the original signature
    v = signing.verify(evil, tmp / bundle.name)
    inp = _clean_input()
    inp["artifact"]["signature"] = {k: v.get(k) for k in ("signature_valid", "trusted_signer", "digest_match",
                                                          "sbom_match")}
    return {"id": "RT-2", "attack": "Backdoor injected into the release tarball after signing",
            "evidence": {"verify_errors": v["errors"]},
            "controls": ["artifact digest pinned in signed in-toto statement", "OPA deploy gate"],
            "decision": _decide(inp)}


def rt3_resign(tmp: Path, artifact: Path) -> dict:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    evil = _tamper(artifact, tmp / ("resigned-" + artifact.name))
    attacker_key = Ed25519PrivateKey.generate()
    bundle = signing.sign(evil, None, private_key=attacker_key)
    v = signing.verify(evil, bundle)
    inp = _clean_input()
    inp["artifact"]["signature"] = {k: v.get(k) for k in ("signature_valid", "trusted_signer", "digest_match",
                                                          "sbom_match")}
    return {"id": "RT-3", "attack": "Tampered artifact re-signed with the attacker's own key",
            "evidence": {"signature_valid": v["signature_valid"], "trusted_signer": v["trusted_signer"],
                         "verify_errors": v["errors"]},
            "controls": ["trusted signer identity pinning", "OPA deploy gate"], "decision": _decide(inp)}


def rt4_sbom_swap(tmp: Path, artifact: Path, bundle: Path, real_sbom: Path) -> dict:
    fake = json.loads(real_sbom.read_text())
    fake["components"] = [c for c in fake.get("components", []) if c.get("name") not in ("flask", "urllib3")]
    fake_path = tmp / "sbom.cdx.json"
    fake_path.write_text(json.dumps(fake))
    v = signing.verify(artifact, bundle, sbom=fake_path)
    inp = _clean_input()
    inp["artifact"]["signature"] = {k: v.get(k) for k in ("signature_valid", "trusted_signer", "digest_match",
                                                          "sbom_match")}
    return {"id": "RT-4", "attack": "SBOM swapped for a 'clean' one to hide vulnerable components",
            "evidence": {"verify_errors": v["errors"]},
            "controls": ["SBOM digest bound in signed attestation", "OPA deploy gate"], "decision": _decide(inp)}


def run_redteam() -> dict:
    real_sbom = REPORTS / "sbom.cdx.json"
    if not real_sbom.exists():
        sbom_mod.run_sbom()
    artifact = signing.build_artifact()
    bundle = signing.sign(artifact, real_sbom)
    with tempfile.TemporaryDirectory(prefix="redteam-") as t:
        tmp = Path(t)
        scenarios = [rt1_typosquat(tmp), rt2_tamper(tmp, artifact, bundle), rt3_resign(tmp, artifact),
                     rt4_sbom_swap(tmp, artifact, bundle, real_sbom)]
    for s in scenarios:
        s["blocked"] = not s["decision"]["allow"]
        log("REDTEAM", f"{s['id']} {s['attack']:<62} -> {'BLOCKED ✅' if s['blocked'] else 'MISSED ❌'}")
    report = {"scenarios": scenarios, "blocked": sum(s["blocked"] for s in scenarios), "total": len(scenarios)}
    write_json("redteam.json", report)
    (REPORTS / "redteam-report.md").write_text(_markdown(report), encoding="utf-8")
    return report


def _markdown(r: dict) -> str:
    out = ["# Supply-Chain Red Team Exercise", "",
           f"**Result: {r['blocked']}/{r['total']} attacks blocked before deployment.**", "",
           "| ID | Attack | Detected by | Outcome | Gate reasons |", "|---|---|---|---|---|"]
    for s in r["scenarios"]:
        out.append(f"| {s['id']} | {s['attack']} | {', '.join(s['controls'])} | "
                   f"{'BLOCKED' if s['blocked'] else 'MISSED'} | {'; '.join(s['decision']['deny'])} |")
    out += ["", "## Evidence", ""]
    for s in r["scenarios"]:
        out += [f"### {s['id']} - {s['attack']}", "```json", json.dumps(s["evidence"], indent=2), "```", ""]
    return "\n".join(out)
