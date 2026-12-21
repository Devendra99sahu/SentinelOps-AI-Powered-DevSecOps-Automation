"""Stage: Agentic AI alert triage.

* SAST alerts  -> per-alert agent (LLM if configured, else heuristic agent)
* Dependency CVEs -> context-aware prioritisation (is the vulnerable package
  imported directly by our code, or only pulled in transitively?)
"""
from __future__ import annotations

import re

from ..common import REPORTS, ROOT, log, sev_rank, write_json
from . import heuristics, llm

PRIORITY_ORDER = {"P1": 0, "P2": 1, "P3": 2, "P4": 3}


def _direct_imports() -> set[str]:
    names = set()
    for py in (ROOT / "app").rglob("*.py"):
        for m in re.finditer(r"^\s*(?:from|import)\s+([A-Za-z_][\w]*)", py.read_text(encoding="utf-8"), re.M):
            names.add(m.group(1).lower())
    return names


def triage_dependencies(vulns: list[dict]) -> list[dict]:
    imported = _direct_imports()
    out = []
    for v in vulns:
        direct = v["package"].replace("-", "_") in imported
        base = sev_rank(v["severity"])
        score = base + (1 if direct else 0) + (1 if v.get("fixed_in") else 0)
        prio = "P1" if score >= 5 else "P2" if score >= 4 else "P3" if score >= 2 else "P4"
        out.append({
            **{k: v[k] for k in ("id", "package", "installed", "fixed_in", "severity")},
            "directly_imported": direct,
            "priority": prio,
            "reason": (f"{v['package']} is imported directly by app code" if direct else
                       f"{v['package']} is not imported by app code (transitive or unused)")
                      + (f"; fix available in {v['fixed_in']}" if v.get("fixed_in") else "; no fix yet"),
        })
    out.sort(key=lambda x: (PRIORITY_ORDER[x["priority"]], -sev_rank(x["severity"])))
    return out


def run_triage(findings: list[dict], vulns: list[dict], use_llm: bool | None = None) -> dict:
    use_llm = llm.available() if use_llm is None else use_llm
    client = llm.make_client() if use_llm else None
    results = []
    for f in findings:
        res = None
        if use_llm:
            try:
                res = llm.triage_finding(f, client=client)
            except Exception as exc:
                log("TRIAGE", f"LLM failed on {f['id']} ({exc}); falling back to heuristic agent")
        results.append(res or heuristics.triage_finding(f))
    results.sort(key=lambda r: (PRIORITY_ORDER.get(r["priority"], 9), r["finding_id"]))

    tp = [r for r in results if r["verdict"] == "true_positive"]
    fp = [r for r in results if r["verdict"] == "false_positive"]
    nr = [r for r in results if r["verdict"] == "needs_review"]
    raw = len(results)
    metrics = {
        "raw_alerts": raw,
        "true_positive": len(tp),
        "false_positive": len(fp),
        "needs_review": len(nr),
        "noise_reduction_pct": round(100 * len(fp) / raw, 1) if raw else 0.0,
        "alerts_for_humans": len(tp) + len(nr),
        "p1": sum(1 for r in results if r["priority"] == "P1" and r["verdict"] == "true_positive"),
        "engine": "llm" if use_llm else "heuristic-agent",
    }
    deps = triage_dependencies(vulns)
    report = {"metrics": metrics, "sast": results, "dependencies": deps}
    write_json("triage.json", report)
    (REPORTS / "triage-summary.md").write_text(render_markdown(report), encoding="utf-8")
    log("TRIAGE", f"{raw} alerts -> {len(tp)} TP, {len(fp)} FP filtered, {len(nr)} review "
                  f"({metrics['noise_reduction_pct']}% noise removed) [{metrics['engine']}]")
    return report


def render_markdown(report: dict) -> str:
    m = report["metrics"]
    lines = [
        "## 🤖 AI Security Triage",
        "",
        f"**{m['raw_alerts']}** raw SAST alerts → **{m['alerts_for_humans']}** need attention "
        f"(**{m['false_positive']}** false positives auto-filtered, {m['noise_reduction_pct']}% noise reduction). "
        f"Engine: `{m['engine']}`",
        "",
        "| Priority | Verdict | Rule | Location | Reason |",
        "|---|---|---|---|---|",
    ]
    for r in report["sast"]:
        icon = {"true_positive": "🔴", "false_positive": "⚪", "needs_review": "🟡"}[r["verdict"]]
        lines.append(f"| {r['priority']} | {icon} {r['verdict']} | {r['rule_id']} | "
                     f"`{r['file']}:{r['line']}` | {r['reason'].replace('|', '/')} |")
    if report["dependencies"]:
        lines += ["", "### Dependency CVEs (context-aware priority)", "",
                  "| Priority | CVE | Package | Installed → Fixed | Why |", "|---|---|---|---|---|"]
        for d in report["dependencies"]:
            lines.append(f"| {d['priority']} | {d['id']} | {d['package']} | {d['installed']} → "
                         f"{d['fixed_in'] or 'n/a'} | {d['reason']} |")
    return "\n".join(lines) + "\n"
