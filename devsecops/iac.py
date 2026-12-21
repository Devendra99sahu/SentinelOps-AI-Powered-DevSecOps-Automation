"""Stage: Infrastructure-as-Code scanning (Terraform).

Uses Checkov when installed (CI always installs it). Otherwise a small
built-in scanner covering the highest-impact misconfigurations runs, using the
same Checkov check IDs so reports look identical.

Two scan targets with different policies:
  iac/terraform          -> ENFORCED: any failure blocks the pipeline
  iac/insecure-examples  -> REPORT ONLY: demo of what the scanner catches
"""
from __future__ import annotations

import json
import re

from .common import ROOT, have_tool, log, run, tool_path, write_json

TARGETS = {"iac/terraform": "enforce", "iac/insecure-examples": "report"}


def _blocks(text: str):
    for m in re.finditer(r'resource\s+"([\w-]+)"\s+"([\w-]+)"\s*\{', text):
        depth, i = 1, m.end()
        while depth and i < len(text):
            depth += {"{": 1, "}": -1}.get(text[i], 0)
            i += 1
        yield m.group(1), m.group(2), text[m.end():i - 1], text[:m.start()].count("\n") + 1


def _attr(body: str, name: str):
    m = re.search(rf"^\s*{name}\s*=\s*(.+?)\s*(?:#.*)?$", body, re.M)
    return m.group(1).strip().strip('"') if m else None


BUILTIN_RULES = [
    ("CKV_AWS_20", "aws_s3_bucket_acl", "S3 bucket ACL allows public READ access", "critical",
     lambda b: (_attr(b, "acl") or "") in ("public-read", "public-read-write")),
    ("CKV_AWS_24", "aws_security_group", "Security group allows SSH (22) from 0.0.0.0/0", "high",
     lambda b: re.search(r"from_port\s*=\s*22", b) is not None and "0.0.0.0/0" in b),
    ("CKV_AWS_63", "aws_iam_policy", 'IAM policy allows "*" as an action', "critical",
     lambda b: re.search(r'Action"?\s*[=:]\s*\[?\s*"\*"', b) is not None),
    ("CKV_AWS_17", "aws_db_instance", "RDS instance is publicly accessible", "critical",
     lambda b: _attr(b, "publicly_accessible") == "true"),
    ("CKV_AWS_16", "aws_db_instance", "RDS storage is not encrypted at rest", "high",
     lambda b: _attr(b, "storage_encrypted") != "true"),
    ("CKV_AWS_51", "aws_ecr_repository", "ECR image tags are mutable", "medium",
     lambda b: _attr(b, "image_tag_mutability") != "IMMUTABLE"),
    ("CKV_AWS_163", "aws_ecr_repository", "ECR scan on push is disabled", "medium",
     lambda b: "scan_on_push = true" not in re.sub(r"\s+", " ", b)),
    ("IAC_SECRET_1", "*", "Hard-coded password in Terraform", "high",
     lambda b: re.search(r'^\s*password\s*=\s*"[^"$]+"', b, re.M) is not None),
]


def scan_builtin(directory: str) -> list[dict]:
    findings = []
    for tf in sorted((ROOT / directory).rglob("*.tf")):
        text = tf.read_text(encoding="utf-8")
        for rtype, rname, body, line in _blocks(text):
            for cid, applies_to, title, sev, check in BUILTIN_RULES:
                if applies_to in (rtype, "*") and check(body):
                    findings.append({"check_id": cid, "resource": f"{rtype}.{rname}", "title": title,
                                     "severity": sev, "file": str(tf.relative_to(ROOT)).replace("\\", "/"),
                                     "line": line})
    return findings


def scan_checkov(directory: str) -> tuple[list[dict], int]:
    proc = run([tool_path("checkov"), "-d", str(ROOT / directory), "--framework", "terraform", "--quiet",
                "--skip-download", "-o", "json"])
    data = json.loads(proc.stdout or "{}")
    if isinstance(data, list):
        data = data[0] if data else {}
    fails = [{"check_id": r["check_id"], "resource": r["resource"], "title": r["check_name"],
              "severity": (r.get("severity") or "medium").lower(),
              "file": directory + r["file_path"], "line": (r.get("file_line_range") or [0])[0]}
             for r in data.get("results", {}).get("failed_checks", [])]
    return fails, data.get("summary", {}).get("passed", 0)


def run_iac() -> dict:
    engine = "checkov" if have_tool("checkov") else "builtin"
    results = {}
    for directory, mode in TARGETS.items():
        if not (ROOT / directory).exists():
            continue
        if engine == "checkov":
            fails, passed = scan_checkov(directory)
        else:
            fails, passed = scan_builtin(directory), None
        results[directory] = {"mode": mode, "failed": len(fails), "passed": passed, "findings": fails}
        log("IaC", f"{directory} [{mode}] -> {len(fails)} failed checks ({engine})")
    blocking = sum(r["failed"] for r in results.values() if r["mode"] == "enforce")
    report = {"engine": engine, "targets": results, "blocking_failures": blocking}
    write_json("iac.json", report)
    return report
