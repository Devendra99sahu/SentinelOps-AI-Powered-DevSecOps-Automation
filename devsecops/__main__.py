"""Command line entry point:  python -m devsecops <command>

  all        run the whole pipeline locally (offline-capable) + dashboard
  sast       Bandit scan -> reports/sast-findings.json
  sbom       CycloneDX SBOM + validation + drift -> reports/sbom.cdx.json
  vulnscan   dependency CVEs from the SBOM -> reports/vulns.json   [--online]
  triage     AI agent triage of SAST + CVEs -> reports/triage.json
  iac        Terraform scan -> reports/iac.json
  dast       change-aware DAST generation + run -> reports/dast.json [--base REF]
  sign       build + sign + verify artifact -> reports/signature.json
  gate       OPA zero-trust deploy decision -> reports/gate-decision.json [--enforce]
  depbot     propose/validate CVE patches [--no-validate] [--open-pr]
  redteam    supply-chain attack simulation -> reports/redteam-report.md
  dashboard  CNAPP dashboard -> reports/dashboard.html
  audit      supply-chain & SBOM audit report -> reports/audit-report.md
  feedback   teach the triage agent: --finding SAST-006 --verdict false_positive --reason "..."
  baseline   accept the current SBOM as the new approved baseline
  cosign-evidence  (CI) record cosign verification results:
             --image ghcr.io/o/r --digest sha256:.. --verified true --attested true
"""
from __future__ import annotations

import argparse
import json
import os
import sys

from .common import REPORTS, SECURITY, log, read_json


def _summary(text: str) -> None:
    """Append markdown to the GitHub Actions job summary when running in CI."""
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if path:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(text + "\n")


def main(argv=None) -> int:
    for stream in (sys.stdout, sys.stderr):  # Windows consoles: never crash on emoji/✓ in logs
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass
    p = argparse.ArgumentParser(prog="devsecops", description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    p.add_argument("command")
    p.add_argument("--online", action="store_true", help="query OSV.dev when grype is not installed")
    p.add_argument("--base", default=None, help="git ref to diff against for DAST (e.g. origin/main)")
    p.add_argument("--enforce", action="store_true", help="exit 1 when the gate denies")
    p.add_argument("--no-validate", action="store_true")
    p.add_argument("--open-pr", action="store_true")
    p.add_argument("--no-llm", action="store_true", help="force the heuristic triage agent")
    p.add_argument("--finding"), p.add_argument("--verdict"), p.add_argument("--reason")
    p.add_argument("--image"), p.add_argument("--digest")
    p.add_argument("--verified", default="false"), p.add_argument("--attested", default="false")
    a = p.parse_args(argv)
    REPORTS.mkdir(parents=True, exist_ok=True)
    cmd = a.command

    if cmd in ("sast", "all"):
        from .sast import run_sast
        run_sast()
    if cmd in ("sbom", "all"):
        from .sbom import run_sbom
        run_sbom()
    if cmd in ("vulnscan", "all"):
        from .vulnscan import run_vulnscan
        run_vulnscan(read_json("sbom-summary.json"), online=a.online)
    if cmd in ("triage", "all"):
        from .triage.agent import run_triage
        findings = (read_json("sast-findings.json") or {}).get("findings", [])
        vulns = (read_json("vulns.json") or {}).get("vulnerabilities", [])
        run_triage(findings, vulns, use_llm=False if a.no_llm else None)
        _summary((REPORTS / "triage-summary.md").read_text(encoding="utf-8"))
    if cmd in ("iac", "all"):
        from .iac import run_iac
        run_iac()
    if cmd in ("dast", "all"):
        from .dast.generator import run_dast
        run_dast(a.base)
    if cmd in ("sign", "all"):
        from .signing import run_sign_and_verify
        run_sign_and_verify()
    if cmd in ("depbot", "all"):
        from .depbot import run_depbot
        run_depbot(validate=not a.no_validate and cmd == "depbot", open_pull_request=a.open_pr)
    if cmd in ("redteam", "all"):
        from .redteam import run_redteam
        r = run_redteam()
        _summary((REPORTS / "redteam-report.md").read_text(encoding="utf-8").split("## Evidence")[0])
        if cmd == "redteam" and r["blocked"] < r["total"]:
            return 1
    decision = None
    if cmd in ("gate", "all"):
        from .policy import run_gate
        decision = run_gate()
        lines = ["## 🚦 Zero-trust deployment gate", "",
                 f"**{'ALLOW ✅' if decision['allow'] else 'DENY ⛔'}** (engine: `{decision['engine']}`)", ""]
        lines += [f"- ⛔ {d}" for d in decision["deny"]] + [f"- ⚠️ {w}" for w in decision["warn"]]
        _summary("\n".join(lines))
    if cmd in ("dashboard", "all"):
        from .dashboard import run_dashboard
        run_dashboard()
    if cmd in ("audit", "all"):
        from .audit import run_audit
        run_audit()

    if cmd == "feedback":
        from .triage.tools import record_feedback
        findings = {f["id"]: f for f in (read_json("sast-findings.json") or {}).get("findings", [])}
        if a.finding not in findings or a.verdict not in ("true_positive", "false_positive", "needs_review"):
            print("usage: feedback --finding SAST-00X --verdict false_positive|true_positive|needs_review --reason ...")
            return 2
        entry = record_feedback(findings[a.finding], a.verdict, a.reason or "analyst decision")
        log("FEEDBACK", f"stored decision for {entry['rule_id']} in {entry['file']} -> {a.verdict}")
    elif cmd == "cosign-evidence":
        from .signing import write_cosign_evidence
        write_cosign_evidence(a.image, a.digest, a.verified == "true", a.attested == "true")
    elif cmd == "baseline":
        sb = read_json("sbom-summary.json")
        (SECURITY / "sbom-baseline.json").write_text(json.dumps(
            {"components": [{"name": c["name"], "version": c["version"]} for c in sb["components"]]}, indent=2))
        log("BASELINE", f"approved {len(sb['components'])} components as the SBOM baseline")
    elif cmd not in ("all", "sast", "sbom", "vulnscan", "triage", "iac", "dast", "sign", "gate", "depbot",
                     "redteam", "dashboard", "audit"):
        p.print_help()
        return 2

    if decision is not None and a.enforce and not decision["allow"]:
        return 1
    if cmd == "all":
        print(f"\nOpen the dashboard: {REPORTS / 'dashboard.html'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
