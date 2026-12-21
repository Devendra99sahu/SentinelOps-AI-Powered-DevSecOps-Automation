"""Stage: SBOM generation (CycloneDX 1.5), validation and drift detection.

Uses Syft when it is installed (that is what CI does). Locally it falls back to
a small built-in generator that reads pinned requirements, so the demo works
offline with zero extra tools.
"""
from __future__ import annotations

import json
import uuid
from pathlib import Path

from .common import (REPORTS, ROOT, SECURITY, have_tool, log, normalize_name, now_iso,
                     parse_requirements, run, sha256_file, tool_path, write_json)

SBOM_FILE = "sbom.cdx.json"
BASELINE = SECURITY / "sbom-baseline.json"


def generate_builtin(requirements: Path) -> dict:
    components = []
    for name, ver in parse_requirements(requirements):
        components.append(
            {
                "type": "library",
                "bom-ref": f"pkg:pypi/{name}@{ver}",
                "name": name,
                "version": ver,
                "purl": f"pkg:pypi/{name}@{ver}",
                "scope": "required",
            }
        )
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": now_iso(),
            "tools": {"components": [{"type": "application", "name": "devsecops-builtin-sbom", "version": "1.0"}]},
            "component": {"type": "application", "name": "shoplite", "version": "1.0.0", "bom-ref": "shoplite"},
            "properties": [{"name": "source:requirements.sha256", "value": sha256_file(requirements)}],
        },
        "components": components,
    }


def components_of(sbom: dict) -> list[dict]:
    out = []
    for c in sbom.get("components", []):
        if c.get("type") not in (None, "library", "framework"):
            continue
        purl = c.get("purl", "")
        if purl and not purl.startswith("pkg:pypi/"):
            continue
        out.append({"name": normalize_name(c["name"]), "version": c.get("version", ""), "purl": purl})
    # de-dup (syft may report the same package from several manifests)
    seen, uniq = set(), []
    for c in out:
        key = (c["name"], c["version"])
        if key not in seen:
            seen.add(key)
            uniq.append(c)
    return sorted(uniq, key=lambda c: c["name"])


def validate(sbom: dict) -> list[str]:
    """Minimal structural validation of a CycloneDX document."""
    errors = []
    if sbom.get("bomFormat") != "CycloneDX":
        errors.append("bomFormat must be 'CycloneDX'")
    if not str(sbom.get("specVersion", "")).startswith("1."):
        errors.append("specVersion missing or unsupported")
    if not sbom.get("metadata", {}).get("timestamp"):
        errors.append("metadata.timestamp missing")
    for c in sbom.get("components", []):
        if not c.get("name"):
            errors.append("component without a name")
        if c.get("type") in ("library", "framework", "application") and not c.get("version"):
            errors.append(f"{c.get('type')} component missing version: {c.get('name')}")
        if c.get("type") == "library" and not c.get("purl"):
            errors.append(f"library component missing purl: {c.get('name')}")
    return errors


def diff_against_baseline(components: list[dict], baseline_path: Path = BASELINE) -> dict:
    if not baseline_path.exists():
        return {"baseline": None, "added": [], "removed": [], "changed": []}
    base = {c["name"]: c["version"] for c in json.loads(baseline_path.read_text())["components"]}
    cur = {c["name"]: c["version"] for c in components}
    added = sorted(f"{n}@{v}" for n, v in cur.items() if n not in base)
    removed = sorted(f"{n}@{v}" for n, v in base.items() if n not in cur)
    changed = sorted(f"{n}: {base[n]} -> {cur[n]}" for n in cur if n in base and base[n] != cur[n])
    return {"baseline": str(baseline_path.relative_to(ROOT)), "added": added, "removed": removed, "changed": changed}


def run_sbom(requirements: Path | None = None, out_name: str = SBOM_FILE) -> dict:
    requirements = requirements or ROOT / "requirements.txt"
    REPORTS.mkdir(parents=True, exist_ok=True)
    out = REPORTS / out_name
    if have_tool("syft") and requirements == ROOT / "requirements.txt":
        proc = run([tool_path("syft"), "scan", f"file:{requirements}", "-q", "-o", f"cyclonedx-json={out}"])
        if proc.returncode != 0 or not out.exists():
            raise RuntimeError(f"syft failed: {proc.stderr}")
        sbom = json.loads(out.read_text(encoding="utf-8"))
        generator = "syft"
    else:
        sbom = generate_builtin(requirements)
        out.write_text(json.dumps(sbom, indent=2), encoding="utf-8")
        generator = "builtin"
    comps = components_of(sbom)
    errors = validate(sbom)
    drift = diff_against_baseline(comps)
    summary = {
        "generator": generator,
        "file": f"reports/{out_name}",
        "sha256": sha256_file(out),
        "component_count": len(comps),
        "components": comps,
        "valid": not errors,
        "validation_errors": errors,
        "drift": drift,
    }
    write_json(out_name.replace(".cdx.json", "-summary.json"), summary)
    log("SBOM", f"{len(comps)} components via {generator}; valid={not errors}; "
               f"drift added={len(drift['added'])} changed={len(drift['changed'])}")
    return summary
