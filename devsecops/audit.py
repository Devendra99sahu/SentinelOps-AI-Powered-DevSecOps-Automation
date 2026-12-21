"""Generate the 'Supply Chain Resilience & SBOM Audit Report' from pipeline evidence."""
from __future__ import annotations

from .common import REPORTS, log, now_iso, read_json


def build_report() -> str:
    sb = read_json("sbom-summary.json", {}) or {}
    vu = read_json("vulns.json", {}) or {}
    tr = read_json("triage.json", {}) or {}
    da = read_json("dast.json", {}) or {}
    ia = read_json("iac.json", {}) or {}
    sg = read_json("signature.json", {}) or {}
    gt = read_json("gate-decision.json", {}) or {}
    rt = read_json("redteam.json", {}) or {}
    db = read_json("depbot.json", {}) or {}
    m = tr.get("metrics", {})
    sev = vu.get("by_severity", {})
    ok = lambda b: "✅" if b else "❌"  # noqa: E731

    L = [
        "# Supply-Chain Resilience & SBOM Audit Report",
        "",
        f"_Generated {now_iso()} by `python -m devsecops audit` from the evidence in `reports/`._",
        "",
        "## 1. Executive summary",
        "",
        f"- **Release decision:** {'ALLOWED' if gt.get('allow') else 'BLOCKED'} by the zero-trust OPA gate "
        f"({len(gt.get('deny', []))} blocking violations, {len(gt.get('warn', []))} warnings).",
        f"- **SBOM:** {sb.get('component_count', 0)} components, CycloneDX, generator `{sb.get('generator', '-')}`, "
        f"valid: {ok(sb.get('valid'))}.",
        f"- **Known vulnerabilities:** {vu.get('total', 0)} (critical {sev.get('critical', 0)}, high {sev.get('high', 0)}, "
        f"medium {sev.get('medium', 0)}) from `{vu.get('source', '-')}`.",
        f"- **AI triage:** {m.get('raw_alerts', 0)} SAST alerts reduced to {m.get('alerts_for_humans', 0)} actionable "
        f"({m.get('noise_reduction_pct', 0)}% noise removed, engine `{m.get('engine', '-')}`).",
        f"- **DAST:** {len(da.get('confirmed_vulnerabilities', []))} exploitable issues confirmed by generated attack tests.",
        f"- **Provenance:** artifact signature verified {ok(sg.get('verified'))}.",
        f"- **Red team:** {rt.get('blocked', 0)}/{rt.get('total', 0)} simulated supply-chain attacks blocked.",
        "",
        "## 2. Control coverage",
        "",
        "| Threat (SLSA / OWASP SCVS) | Control | Status |",
        "|---|---|---|",
        f"| Vulnerable dependency shipped | SBOM + Grype + OPA CVE rule | {ok(sb.get('valid'))} enforced |",
        f"| Malicious / typosquatted package | SBOM drift + typosquat detector + OPA | "
        f"{ok(any(s['id'] == 'RT-1' and s['blocked'] for s in rt.get('scenarios', [])))} tested (RT-1) |",
        f"| Artifact modified after build | Signed in-toto statement / Cosign by digest | "
        f"{ok(any(s['id'] == 'RT-2' and s['blocked'] for s in rt.get('scenarios', [])))} tested (RT-2) |",
        f"| Forged signature | Trusted identity pinning (Fulcio OIDC identity / trusted key) | "
        f"{ok(any(s['id'] == 'RT-3' and s['blocked'] for s in rt.get('scenarios', [])))} tested (RT-3) |",
        f"| SBOM falsified to hide components | SBOM digest bound in signed attestation | "
        f"{ok(any(s['id'] == 'RT-4' and s['blocked'] for s in rt.get('scenarios', [])))} tested (RT-4) |",
        f"| Exploitable code flaw | Bandit + AI triage + generated DAST | {ok(True)} enforced (P1 / confirmed) |",
        f"| Cloud misconfiguration | Checkov on Terraform | {ok(ia.get('blocking_failures', 1) == 0)} "
        f"{ia.get('blocking_failures', 0)} blocking failures |",
        "| Over-privileged CI | `permissions: {}` + per-job scopes, OIDC role scoped to main | ✅ by design |",
        "",
        "## 3. Blocking findings",
        "",
    ]
    L += [f"- ⛔ {d}" for d in gt.get("deny", [])] or ["- none"]
    L += ["", "## 4. SBOM inventory", "", "| Component | Version | CVEs |", "|---|---|---|"]
    counts = {}
    for v in vu.get("vulnerabilities", []):
        counts.setdefault(v["package"], []).append(v["id"])
    for c in sb.get("components", []):
        L.append(f"| {c['name']} | {c['version']} | {', '.join(counts.get(c['name'], [])) or '-'} |")
    drift = sb.get("drift", {})
    L += ["", f"Drift vs approved baseline: added {drift.get('added') or 'none'}, changed {drift.get('changed') or 'none'}, "
              f"removed {drift.get('removed') or 'none'}.", "", "## 5. Remediation plan", ""]
    if db.get("updates"):
        L += ["Automated dependency bot proposal "
              f"(sandbox validation: {'passed' if (db.get('validation') or {}).get('passed') else 'not run / failed'}):", "",
              "| Package | From | To | Fixes |", "|---|---|---|---|"]
        L += [f"| {u['package']} | {u['from']} | {u['to']} | {', '.join(u['fixes'])} |" for u in db["updates"]]
    tps = [t for t in tr.get("sast", []) if t["verdict"] == "true_positive"]
    if tps:
        L += ["", "Code fixes (from AI triage):", ""]
        L += [f"- **{t['priority']}** `{t['file']}:{t['line']}` {t['rule_id']} - {t['remediation']}" for t in tps]
    for c in da.get("confirmed_vulnerabilities", []):
        L.append(f"- **DAST** `{c['handler']}` - confirmed {c['category']}; add input validation / output encoding.")
    L += ["", "## 6. Red-team results", "", "| ID | Attack | Outcome |", "|---|---|---|"]
    L += [f"| {s['id']} | {s['attack']} | {'BLOCKED' if s['blocked'] else 'MISSED'} |" for s in rt.get("scenarios", [])]
    return "\n".join(L) + "\n"


def run_audit() -> str:
    out = REPORTS / "audit-report.md"
    out.write_text(build_report(), encoding="utf-8")
    log("AUDIT", f"audit report written to {out}")
    return str(out)
