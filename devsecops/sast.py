"""Stage: Static Application Security Testing (Bandit) -> normalised findings."""
from __future__ import annotations

import json

from .common import REPORTS, ROOT, SECURITY, have_tool, log, run, tool_path, write_json

SCAN_TARGETS = ["app"]  # includes app/tests (the app's own unit tests)


def _normalise_bandit(raw: dict) -> list[dict]:
    findings = []
    for i, r in enumerate(raw.get("results", []), start=1):
        rel = r["filename"].replace("\\", "/")
        if str(ROOT).replace("\\", "/") in rel:
            rel = rel.split(str(ROOT).replace("\\", "/") + "/", 1)[1]
        rel = rel.lstrip("./")
        cwe = r.get("issue_cwe") or {}
        findings.append(
            {
                "id": f"SAST-{i:03d}",
                "tool": "bandit",
                "rule_id": r.get("test_id"),
                "rule_name": r.get("test_name"),
                "title": r.get("issue_text"),
                "severity": (r.get("issue_severity") or "LOW").lower(),
                "confidence": (r.get("issue_confidence") or "LOW").lower(),
                "file": rel,
                "line": r.get("line_number"),
                "code": r.get("code", "").strip(),
                "cwe": f"CWE-{cwe.get('id')}" if cwe.get("id") else None,
            }
        )
    return findings


def run_sast() -> list[dict]:
    raw_path = REPORTS / "bandit-raw.json"
    REPORTS.mkdir(parents=True, exist_ok=True)
    targets = [str(ROOT / t) for t in SCAN_TARGETS if (ROOT / t).exists()]
    if have_tool("bandit"):
        # -ll would hide LOW findings; we keep everything and let the AI triage decide.
        proc = run([tool_path("bandit"), "-r", *targets, "-f", "json", "-o", str(raw_path), "-q"])
        if not raw_path.exists():
            raise RuntimeError(f"bandit failed: {proc.stderr}")
        raw = json.loads(raw_path.read_text(encoding="utf-8"))
        source = "bandit (live)"
    else:
        fixture = SECURITY / "sample-bandit.json"
        log("SAST", "bandit not installed -> using recorded fixture security/sample-bandit.json")
        raw = json.loads(fixture.read_text(encoding="utf-8"))
        source = "bandit (fixture)"
    findings = _normalise_bandit(raw)
    write_json("sast-findings.json", {"source": source, "count": len(findings), "findings": findings})
    log("SAST", f"{len(findings)} raw findings from {source}")
    return findings
