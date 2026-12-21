"""Tools the triage agent can call to gather context about a finding.

The same tool functions are used by both engines:
  * the LLM agent (exposed as OpenAI function-calling tools), and
  * the deterministic heuristic agent (called directly).
"""
from __future__ import annotations

import ast
import hashlib
import json
import re
from functools import lru_cache
from pathlib import Path

from ..common import ROOT, SECURITY

FEEDBACK_FILE = SECURITY / "triage-feedback.json"

CWE_INFO = {
    "CWE-89": "SQL Injection - attacker-controlled data changes the structure of a SQL query.",
    "CWE-79": "Cross-site Scripting - untrusted data rendered as HTML/JS.",
    "CWE-22": "Path Traversal - attacker controls a filesystem path.",
    "CWE-259": "Hard-coded password / secret in source code.",
    "CWE-327": "Use of a broken or risky cryptographic algorithm.",
    "CWE-330": "Use of insufficiently random values (matters only for security tokens).",
    "CWE-94": "Code injection - e.g. Flask debug console reachable remotely.",
    "CWE-703": "Improper check of exceptional conditions (e.g. assert stripped with -O).",
    "CWE-78": "OS command injection.",
}

SECURITY_WORDS = re.compile(r"token|secret|passw|auth|session|otp|nonce|key|salt|sign|crypt", re.I)


@lru_cache(maxsize=64)
def _source(file: str) -> str:
    path = (ROOT / file).resolve()
    if ROOT not in path.parents:  # never read outside the repo
        return ""
    return path.read_text(encoding="utf-8") if path.exists() else ""


def read_code_context(file: str, line: int, radius: int = 4) -> str:
    """Return the lines around `line` with line numbers."""
    lines = _source(file).splitlines()
    lo, hi = max(1, line - radius), min(len(lines), line + radius)
    return "\n".join(f"{'>>' if n == line else '  '} {n:4d} | {lines[n - 1]}" for n in range(lo, hi + 1))


def is_test_code(file: str) -> dict:
    p = file.replace("\\", "/")
    is_test = p.startswith("tests/") or "/tests/" in p or Path(p).name.startswith("test_")
    return {"file": file, "is_test_code": is_test}


def _enclosing_function(file: str, line: int):
    try:
        tree = ast.parse(_source(file))
    except SyntaxError:
        return None
    best = None
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            end = getattr(node, "end_lineno", node.lineno)
            if node.lineno <= line <= end and (best is None or node.lineno > best.lineno):
                best = node
    return best


def route_exposure(file: str, line: int) -> dict:
    """Is the flagged line inside a Flask route handler (internet-reachable)?"""
    fn = _enclosing_function(file, line)
    if fn is None:
        in_main = "__main__" in "\n".join(_source(file).splitlines()[max(0, line - 3):line])
        return {"function": None, "route": None, "exposed": False, "module_level_main_block": in_main}
    route = None
    for dec in fn.decorator_list:
        if isinstance(dec, ast.Call) and getattr(dec.func, "attr", "") in ("route", "get", "post", "put", "delete"):
            if dec.args and isinstance(dec.args[0], ast.Constant):
                route = dec.args[0].value
    return {"function": fn.name, "route": route, "exposed": route is not None}


def user_input_flow(file: str, line: int) -> dict:
    """Lightweight intra-function taint check: does data from `request.*`
    reach the flagged line?"""
    fn = _enclosing_function(file, line)
    src_lines = _source(file).splitlines()
    flagged = src_lines[line - 1] if 0 < line <= len(src_lines) else ""
    if fn is None:
        return {"tainted": "request." in flagged, "sources": [], "flagged_line": flagged.strip()}
    tainted_vars: set[str] = set()
    sources = []
    for node in ast.walk(fn):
        if isinstance(node, ast.Assign):
            rhs = ast.get_source_segment(_source(file), node.value) or ""
            uses_taint = "request." in rhs or any(re.search(rf"\b{v}\b", rhs) for v in tainted_vars)
            if uses_taint:
                for t in node.targets:
                    if isinstance(t, ast.Name):
                        tainted_vars.add(t.id)
                        sources.append(f"line {node.lineno}: {t.id} <- {rhs[:60]}")
    # the flagged statement may span several lines (bandit reports the first)
    stmt_text = flagged
    for node in ast.walk(fn):
        if isinstance(node, ast.stmt) and node.lineno <= line <= getattr(node, "end_lineno", node.lineno):
            seg = ast.get_source_segment(_source(file), node) or ""
            if len(seg) < 400:
                stmt_text = seg
    hit = "request." in stmt_text or any(re.search(rf"\b{v}\b", stmt_text) for v in tainted_vars)
    return {"tainted": hit, "tainted_variables": sorted(tainted_vars), "sources": sources,
            "flagged_line": flagged.strip()}


def security_context(file: str, line: int) -> dict:
    """Does the surrounding code deal with secrets/tokens/auth?"""
    fn = _enclosing_function(file, line)
    if fn is not None:
        text = ast.get_source_segment(_source(file), fn) or ""
        name = fn.name
    else:
        lines = _source(file).splitlines()
        text, name = "\n".join(lines[max(0, line - 3): line + 2]), None
    words = sorted({m.group(0).lower() for m in SECURITY_WORDS.finditer(text)})
    return {"function": name, "security_relevant": bool(words), "keywords": words}


def cwe_info(cwe: str | None) -> str:
    return CWE_INFO.get(cwe or "", "No description available.")


def source_line(file: str, line: int) -> str:
    lines = _source(file).splitlines()
    return lines[line - 1].strip() if 0 < line <= len(lines) else ""


def _fingerprint(f: dict) -> str:
    """Stable id for a finding: rule + file + the flagged source text (survives line shifts)."""
    text = source_line(f["file"], f["line"])
    return hashlib.sha256(f"{f['rule_id']}|{f['file']}|{text}".encode()).hexdigest()[:16]


def load_feedback() -> list[dict]:
    if FEEDBACK_FILE.exists():
        return json.loads(FEEDBACK_FILE.read_text(encoding="utf-8")).get("decisions", [])
    return []


def lookup_feedback(finding: dict) -> dict | None:
    """Analyst decisions the agent has 'learned' from (exact fingerprint first,
    then a rule-level pattern for the same file pattern)."""
    fp = _fingerprint(finding)
    decisions = load_feedback()
    for d in decisions:
        if d.get("fingerprint") == fp:
            return {"match": "exact", **d}
    for d in decisions:
        pat = d.get("pattern")
        if pat and d.get("rule_id") == finding["rule_id"] and re.search(pat["file_regex"], finding["file"]):
            return {"match": "pattern", **d}
    return None


def record_feedback(finding: dict, verdict: str, reason: str, analyst: str = "analyst") -> dict:
    decisions = load_feedback()
    entry = {
        "fingerprint": _fingerprint(finding),
        "rule_id": finding["rule_id"],
        "file": finding["file"],
        "code": source_line(finding["file"], finding["line"])[:200],
        "verdict": verdict,
        "reason": reason,
        "analyst": analyst,
    }
    decisions = [d for d in decisions if d.get("fingerprint") != entry["fingerprint"]] + [entry]
    FEEDBACK_FILE.write_text(json.dumps({"decisions": decisions}, indent=2), encoding="utf-8")
    return entry


# JSON schemas for LLM function calling --------------------------------------
TOOL_SCHEMAS = [
    {"type": "function", "function": {"name": "read_code_context",
     "description": "Read source lines around the finding.",
     "parameters": {"type": "object", "properties": {"file": {"type": "string"}, "line": {"type": "integer"},
                    "radius": {"type": "integer"}}, "required": ["file", "line"]}}},
    {"type": "function", "function": {"name": "is_test_code",
     "description": "Check whether a file is test code (not shipped to production).",
     "parameters": {"type": "object", "properties": {"file": {"type": "string"}}, "required": ["file"]}}},
    {"type": "function", "function": {"name": "route_exposure",
     "description": "Check whether the line is inside an HTTP route handler reachable by users.",
     "parameters": {"type": "object", "properties": {"file": {"type": "string"}, "line": {"type": "integer"}},
                    "required": ["file", "line"]}}},
    {"type": "function", "function": {"name": "user_input_flow",
     "description": "Intra-function taint analysis: does user input (flask.request) reach this line?",
     "parameters": {"type": "object", "properties": {"file": {"type": "string"}, "line": {"type": "integer"}},
                    "required": ["file", "line"]}}},
    {"type": "function", "function": {"name": "security_context",
     "description": "Does the surrounding function handle tokens, secrets, passwords or auth?",
     "parameters": {"type": "object", "properties": {"file": {"type": "string"}, "line": {"type": "integer"}},
                    "required": ["file", "line"]}}},
    {"type": "function", "function": {"name": "submit_verdict",
     "description": "Submit the final triage decision. Call exactly once.",
     "parameters": {"type": "object", "properties": {
         "verdict": {"type": "string", "enum": ["true_positive", "false_positive", "needs_review"]},
         "priority": {"type": "string", "enum": ["P1", "P2", "P3", "P4"]},
         "reason": {"type": "string"},
         "remediation": {"type": "string"}},
         "required": ["verdict", "priority", "reason"]}}},
]

TOOL_FUNCS = {
    "read_code_context": read_code_context,
    "is_test_code": is_test_code,
    "route_exposure": route_exposure,
    "user_input_flow": user_input_flow,
    "security_context": security_context,
}
