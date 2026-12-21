"""Stage: unified CNAPP-style dashboard.

Consolidates SBOM, signatures/provenance, vulnerability scan, AI triage
decisions (with the agent's reasoning trace), DAST, IaC, policy gate and red
team results into ONE self-contained HTML file: reports/dashboard.html
(no server, no JS framework - open it in any browser or publish via Pages).
"""
from __future__ import annotations

import json
from html import escape as e

from .common import REPORTS, log, now_iso, read_json

CSS = """
:root{--bg:#0d1117;--panel:#161b22;--line:#30363d;--txt:#e6edf3;--mut:#8b949e;--red:#f85149;--org:#f0883e;
--yel:#d29922;--grn:#3fb950;--blu:#58a6ff}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--txt);font:14px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
header{padding:28px 32px 8px}h1{margin:0;font-size:22px}h2{font-size:16px;margin:0 0 12px}
.sub{color:var(--mut);font-size:13px}main{padding:8px 32px 48px;display:grid;gap:20px}
.banner{border-radius:10px;padding:16px 20px;font-weight:600;font-size:16px;border:1px solid}
.deny{background:#3d1214;border-color:var(--red);color:#ffb3ae}.allow{background:#0f2d1a;border-color:var(--grn);color:#a6f3b5}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}
.kpi{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:14px 16px}
.kpi b{display:block;font-size:26px;font-variant-numeric:tabular-nums}.kpi span{color:var(--mut);font-size:12px}
section{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:18px 20px;overflow-x:auto}
table{border-collapse:collapse;width:100%;font-size:13px}th,td{text-align:left;padding:7px 10px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--mut);font-weight:500;white-space:nowrap}code{font:12px ui-monospace,Menlo,Consolas,monospace;color:#c9d1d9}
.chip{display:inline-block;padding:1px 8px;border-radius:999px;font-size:12px;font-weight:600;white-space:nowrap}
.critical,.P1,.true_positive,.fail{background:#4a1518;color:#ff9b95}.high,.P2{background:#4a2a10;color:#ffb77a}
.medium,.P3,.needs_review{background:#3d3010;color:#e8c463}.low,.P4,.unknown{background:#21262d;color:var(--mut)}
.false_positive{background:#21262d;color:var(--mut);text-decoration:line-through}.ok{background:#0f2d1a;color:#7ee28f}
.two{display:grid;grid-template-columns:1fr 1fr;gap:20px}@media(max-width:1000px){.two{grid-template-columns:1fr}}
details summary{cursor:pointer;color:var(--blu);font-size:12px}pre{white-space:pre-wrap;font-size:11px;color:var(--mut);max-width:640px}
ul{margin:6px 0;padding-left:18px}li{margin:3px 0}.mut{color:var(--mut)}
"""


def chip(text, cls=None):
    return f'<span class="chip {e(str(cls or text))}">{e(str(text))}</span>'


def table(headers, rows):
    if not rows:
        return '<p class="mut">Nothing to show.</p>'
    h = "".join(f"<th>{e(x)}</th>" for x in headers)
    b = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows)
    return f"<table><thead><tr>{h}</tr></thead><tbody>{b}</tbody></table>"


def build_dashboard() -> str:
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

    allow = gt.get("allow")
    banner = (f'<div class="banner allow">✅ Deployment ALLOWED - all supply-chain controls passed '
              f'({len(gt.get("warn", []))} warnings)</div>' if allow else
              f'<div class="banner deny">⛔ Deployment BLOCKED by zero-trust policy - '
              f'{len(gt.get("deny", []))} violation(s)</div>')

    kpis = [
        (sb.get("component_count", 0), "SBOM components"),
        (f'{sev.get("critical", 0)}/{sev.get("high", 0)}/{sev.get("medium", 0)}', "CVEs crit/high/med"),
        (f'{m.get("raw_alerts", 0)} → {m.get("alerts_for_humans", 0)}', "SAST alerts → actionable"),
        (f'{m.get("noise_reduction_pct", 0)}%', "AI noise reduction"),
        (len(da.get("confirmed_vulnerabilities", [])), "DAST-confirmed vulns"),
        (ia.get("blocking_failures", 0), "IaC blocking failures"),
        ("✔ verified" if sg.get("verified") else "✘ unverified", "Artifact signature"),
        (f'{rt.get("blocked", 0)}/{rt.get("total", 0)}', "Red-team attacks blocked"),
    ]
    kpi_html = "".join(f'<div class="kpi"><b>{e(str(v))}</b><span>{e(l)}</span></div>' for v, l in kpis)

    gate_rows = [[chip("deny", "fail"), e(x)] for x in gt.get("deny", [])] + \
                [[chip("warn", "medium"), e(x)] for x in gt.get("warn", [])]

    tri_rows = []
    for t in tr.get("sast", []):
        trace = json.dumps(t.get("trace", []), indent=1, default=str)[:3000]
        tri_rows.append([chip(t["priority"]), chip(t["verdict"]), f'<code>{e(t["rule_id"])}</code>',
                         f'<code>{e(t["file"])}:{t["line"]}</code>',
                         e(t["reason"]) + f'<details><summary>agent trace ({e(t.get("engine", ""))})</summary>'
                                          f'<pre>{e(trace)}</pre></details>'])

    dep_rows = [[chip(d["priority"]), chip(d["severity"]), f'<span style="white-space:nowrap">{e(d["id"])}</span>', f'<code>{e(d["package"])}</code>',
                 f'{e(d["installed"])} → {e(str(d["fixed_in"] or "n/a"))}', e(d["reason"])]
                for d in tr.get("dependencies", [])]

    vuln_count = {}
    for v in vu.get("vulnerabilities", []):
        vuln_count[v["package"]] = vuln_count.get(v["package"], 0) + 1
    sbom_rows = [[f'<code>{e(c["name"])}</code>', e(c["version"]), f'<code>{e(c.get("purl", ""))}</code>',
                  chip(f'{vuln_count[c["name"]]} CVE', "high") if c["name"] in vuln_count else chip("clean", "ok")]
                 for c in sb.get("components", [])]
    drift = sb.get("drift", {})

    sig_rows = [[e(k.replace("_", " ")), chip("pass", "ok") if sg.get(k) else chip("fail")]
                for k in ("signature_valid", "trusted_signer", "digest_match", "sbom_match")]

    dast_rows = [[chip(x["category"], "high"), f'<code>{e(x["handler"])}</code>'] for x in
                 da.get("confirmed_vulnerabilities", [])]
    iac_rows = []
    for d, r in ia.get("targets", {}).items():
        for f in r["findings"][:40]:
            iac_rows.append([f'<code>{e(d)}</code>', chip(r["mode"], "P2" if r["mode"] == "enforce" else "low"),
                             f'<code>{e(f["check_id"])}</code>', f'<code>{e(f["resource"])}</code>', e(f["title"])])
    rt_rows = [[e(s["id"]), e(s["attack"]), e(", ".join(s["controls"])),
                chip("blocked", "ok") if s["blocked"] else chip("missed", "fail")] for s in rt.get("scenarios", [])]
    bot_rows = [[f'<code>{e(u["package"])}</code>', e(u["from"]), e(u["to"]), e(", ".join(u["fixes"]))]
                for u in db.get("updates", [])]
    val = db.get("validation") or {}

    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Supply-Chain Security Dashboard</title>
<style>{CSS}</style></head><body>
<header><h1>🛡️ Agentic DevSecOps - Supply-Chain Security Dashboard</h1>
<div class="sub">Generated {e(now_iso())} · SBOM: {e(sb.get("generator", "-"))} · vuln DB: {e(vu.get("source", "-"))}
 · triage: {e(m.get("engine", "-"))} · IaC: {e(ia.get("engine", "-"))} · policy: {e(gt.get("engine", "-"))}</div></header>
<main>
{banner}
<div class="kpis">{kpi_html}</div>
<section><h2>Policy gate decision (OPA)</h2>{table(["", "Reason"], gate_rows)}</section>
<section><h2>🤖 AI alert triage — {m.get("raw_alerts", 0)} raw SAST alerts, {m.get("false_positive", 0)} false positives filtered</h2>
{table(["Priority", "Verdict", "Rule", "Location", "Reasoning"], tri_rows)}</section>
<div class="two">
<section><h2>Dependency CVEs (context-aware priority)</h2>{table(["Prio", "Sev", "ID", "Package", "Fix", "Why"], dep_rows)}</section>
<section><h2>Software Bill of Materials (CycloneDX)</h2>
<p class="mut">valid={e(str(sb.get("valid")))} · sha256 <code>{e(str(sb.get("sha256", ""))[:16])}…</code> ·
drift vs baseline: +{len(drift.get("added", []))} / ~{len(drift.get("changed", []))} / -{len(drift.get("removed", []))}</p>
{table(["Component", "Version", "purl", "Status"], sbom_rows)}</section>
</div>
<div class="two">
<section><h2>Signature & provenance</h2>
<p class="mut"><code>{e(str(sg.get("artifact_path", "")))}</code> · digest <code>{e(str(sg.get("signed_digest", ""))[:24])}…</code><br>
{e(str(sg.get("method", "")))}</p>{table(["Check", "Result"], sig_rows)}</section>
<section><h2>DAST (generated from code changes)</h2>
<p class="mut">{e(str(da.get("scope", "")))} · {da.get("tests_run", 0)} attack tests · {da.get("tests_failed", 0)} succeeded</p>
{table(["Class", "Handler"], dast_rows)}</section>
</div>
<div class="two">
<section><h2>Dependency update bot</h2>
<p class="mut">Sandbox validation: {chip("passed", "ok") if val.get("passed") else (chip("failed", "fail") if val else "not run")}</p>
{table(["Package", "From", "To", "Fixes"], bot_rows)}</section>
<section><h2>Supply-chain red team</h2>{table(["ID", "Attack", "Controls", "Result"], rt_rows)}</section>
</div>
<section><h2>Infrastructure as Code</h2>{table(["Target", "Mode", "Check", "Resource", "Issue"], iac_rows)}</section>
</main></body></html>"""


def run_dashboard() -> str:
    html = build_dashboard()
    out = REPORTS / "dashboard.html"
    out.write_text(html, encoding="utf-8")
    log("DASH", f"dashboard written to {out}")
    return str(out)
