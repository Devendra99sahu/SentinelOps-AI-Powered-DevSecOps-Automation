"""Stage: dependency vulnerability scan of the SBOM.

Order of preference:
  1. Grype (what CI uses)            -> live vulnerability DB
  2. OSV.dev API (--online)          -> live, no install needed
  3. data/offline-advisories.json    -> offline snapshot for demos
All three are normalised into the same reports/vulns.json format.
"""
from __future__ import annotations

import json
import urllib.request

from .common import DATA, REPORTS, have_tool, log, run, sev_rank, tool_path, version_tuple, write_json


def _in_range(ver: str, introduced: str, fixed: str) -> bool:
    v = version_tuple(ver)
    return version_tuple(introduced) <= v < version_tuple(fixed)


def scan_offline(components: list[dict]) -> list[dict]:
    db = json.loads((DATA / "offline-advisories.json").read_text(encoding="utf-8"))["advisories"]
    vulns = []
    for c in components:
        for adv in db:
            if adv["package"] != c["name"]:
                continue
            for introduced, fixed in adv["ranges"]:
                if _in_range(c["version"], introduced, fixed):
                    vulns.append(
                        {
                            "id": adv["id"],
                            "aliases": adv.get("aliases", []),
                            "package": c["name"],
                            "installed": c["version"],
                            "fixed_in": fixed,
                            "severity": adv["severity"],
                            "cvss": adv.get("cvss"),
                            "summary": adv["summary"],
                        }
                    )
    return vulns


def scan_grype(sbom_path) -> list[dict]:
    proc = run([tool_path("grype"), f"sbom:{sbom_path}", "-o", "json", "-q"])
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr)
    data = json.loads(proc.stdout)
    vulns = []
    for m in data.get("matches", []):
        v, a = m["vulnerability"], m["artifact"]
        fixes = v.get("fix", {}).get("versions") or []
        vulns.append(
            {
                "id": v["id"],
                "aliases": [r.get("id") for r in m.get("relatedVulnerabilities", []) if r.get("id")],
                "package": a["name"].lower(),
                "installed": a["version"],
                "fixed_in": sorted(fixes, key=version_tuple)[0] if fixes else None,
                "severity": v.get("severity", "unknown").lower(),
                "cvss": next((c.get("metrics", {}).get("baseScore") for c in v.get("cvss", [])), None),
                "summary": (v.get("description") or "")[:240],
            }
        )
    return vulns


def scan_osv(components: list[dict]) -> list[dict]:
    queries = [{"package": {"name": c["name"], "ecosystem": "PyPI"}, "version": c["version"]} for c in components]
    req = urllib.request.Request(
        "https://api.osv.dev/v1/querybatch",
        data=json.dumps({"queries": queries}).encode(),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=20) as resp:  # nosec B310 - fixed https URL
        results = json.loads(resp.read())["results"]
    vulns = []
    for comp, res in zip(components, results):
        for v in res.get("vulns", []) or []:
            vulns.append(
                {
                    "id": v["id"],
                    "aliases": [],
                    "package": comp["name"],
                    "installed": comp["version"],
                    "fixed_in": None,  # querybatch returns ids only; Grype/offline give fixes
                    "severity": "unknown",
                    "cvss": None,
                    "summary": "see https://osv.dev/vulnerability/" + v["id"],
                }
            )
    return vulns


def run_vulnscan(sbom_summary: dict, online: bool = False) -> dict:
    sbom_path = REPORTS / "sbom.cdx.json"
    components = sbom_summary["components"]
    if have_tool("grype"):
        vulns, source = scan_grype(sbom_path), "grype"
    elif online:
        try:
            vulns, source = scan_osv(components), "osv.dev"
        except Exception as exc:  # network blocked etc.
            log("VULN", f"OSV query failed ({exc}); falling back to offline snapshot")
            vulns, source = scan_offline(components), "offline-snapshot"
    else:
        vulns, source = scan_offline(components), "offline-snapshot"
    vulns.sort(key=lambda v: (-sev_rank(v["severity"]), v["package"]))
    counts = {s: sum(1 for v in vulns if v["severity"] == s) for s in ("critical", "high", "medium", "low", "unknown")}
    report = {"source": source, "total": len(vulns), "by_severity": counts, "vulnerabilities": vulns}
    write_json("vulns.json", report)
    log("VULN", f"{len(vulns)} vulnerable matches via {source}: {counts}")
    return report
