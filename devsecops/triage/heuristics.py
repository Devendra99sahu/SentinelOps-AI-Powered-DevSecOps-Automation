"""Deterministic triage agent.

Works offline with no API key. It follows the same loop an LLM agent would:
gather context with tools -> reason -> decide, and records every tool call in
a trace so the decision is explainable/auditable.
"""
from __future__ import annotations

from ..common import sev_rank
from . import tools

REMEDIATION = {
    "B608": "Use parameterised queries (cursor.execute(sql, params)) - never build SQL with string concatenation.",
    "B105": "Move the secret to an environment variable / secret manager (e.g. GitHub Actions secrets, Vault).",
    "B106": "Move the secret to an environment variable / secret manager.",
    "B201": "Never run Flask with debug=True outside local dev; use a WSGI server (gunicorn) in production.",
    "B324": "Use a keyed HMAC (hmac + sha256) or a proper token generator (secrets.token_urlsafe).",
    "B311": "Use the `secrets` module for anything security-sensitive.",
    "B101": "Replace assert with explicit checks in production code.",
}


class Trace(list):
    def call(self, name, **kwargs):
        result = tools.TOOL_FUNCS[name](**kwargs)
        self.append({"tool": name, "args": kwargs, "observation": result})
        return result


def _priority(sev: str, exposed: bool, tainted: bool) -> str:
    score = sev_rank(sev) + (2 if exposed else 0) + (2 if tainted else 0)
    return "P1" if score >= 6 else "P2" if score >= 4 else "P3" if score >= 2 else "P4"


def triage_finding(f: dict) -> dict:
    trace = Trace()
    rule, file, line = f["rule_id"], f["file"], f["line"]

    # 0. learned analyst feedback ("training" memory)
    fb = tools.lookup_feedback(f)
    trace.append({"tool": "lookup_feedback", "args": {"rule_id": rule, "file": file}, "observation": fb})
    if fb:
        return _result(f, fb["verdict"], "P4" if fb["verdict"] == "false_positive" else "P2",
                       f"Matched analyst feedback ({fb['match']}): {fb['reason']}", trace)

    test = trace.call("is_test_code", file=file)["is_test_code"]
    expo = trace.call("route_exposure", file=file, line=line)
    taint = trace.call("user_input_flow", file=file, line=line)
    ctx = trace.call("security_context", file=file, line=line)
    exposed, tainted = expo["exposed"], taint["tainted"]

    # 1. test code is not shipped -> low-signal rules are noise
    if test and rule in {"B101", "B105", "B106", "B107", "B311", "B404", "B603"}:
        return _result(f, "false_positive", "P4",
                       "Finding is in test code which is never deployed; pattern is expected in tests.", trace)

    # 2. rule-specific reasoning
    if rule == "B608":
        if tainted:
            return _result(f, "true_positive", _priority("high", exposed, True),
                           f"User input ({', '.join(taint['tainted_variables']) or 'request.*'}) is concatenated "
                           f"into SQL{' in route ' + expo['route'] if exposed else ''}. Exploitable SQL injection.",
                           trace)
        return _result(f, "needs_review", "P3", "SQL built from strings but no user input reaches it.", trace)

    if rule in {"B105", "B106", "B107"}:
        code = taint["flagged_line"]
        literal = code.split("=", 1)[-1].strip().strip("'\"") if "=" in code else ""
        if literal.lower() in {"password", "passwd", "pwd", "secret", "token", ""} or literal.isupper():
            return _result(f, "false_positive", "P4",
                           f"String '{literal}' is a field/label name, not a credential value.", trace)
        return _result(f, "true_positive", "P2",
                       "A literal credential/secret value is committed to source control.", trace)

    if rule == "B311":
        if ctx["security_relevant"]:
            return _result(f, "true_positive", "P2",
                           f"Non-crypto PRNG used in security context ({', '.join(ctx['keywords'])}).", trace)
        return _result(f, "false_positive", "P4",
                       f"random used in '{ctx['function']}' for non-security purpose (no secret/token/auth context).",
                       trace)

    if rule in {"B404", "B603", "B607"}:
        if tainted:
            return _result(f, "true_positive", "P1", "User input reaches a subprocess call.", trace)
        return _result(f, "false_positive", "P4",
                       "subprocess used with a fixed argv list, shell=False and no user input.", trace)

    if rule == "B324":
        if ctx["security_relevant"] or exposed:
            return _result(f, "true_positive", _priority("medium", exposed, tainted),
                           f"MD5 used to build a security token{' in route ' + expo['route'] if exposed else ''}; "
                           "tokens are predictable/forgeable.", trace)
        return _result(f, "false_positive", "P4", "MD5 used as a non-security checksum.", trace)

    if rule == "B201":
        main_only = not exposed and expo.get("function") is None
        return _result(f, "true_positive", "P3" if main_only else "P1",
                       "debug=True exposes the Werkzeug debugger (remote code execution) if this entrypoint runs; "
                       "production uses gunicorn so impact is limited to local runs." if main_only else
                       "Debug mode enabled in a reachable code path.", trace)

    if rule == "B101":
        return _result(f, "needs_review", "P4", "assert in application code is stripped with python -O.", trace)

    # 3. default: severity x context
    verdict = "true_positive" if (exposed or tainted) and sev_rank(f["severity"]) >= 2 else "needs_review"
    return _result(f, verdict, _priority(f["severity"], exposed, tainted),
                   f"No specialised rule; exposed={exposed}, tainted={tainted}, severity={f['severity']}.", trace)


def _result(f: dict, verdict: str, priority: str, reason: str, trace: list) -> dict:
    return {
        "finding_id": f["id"],
        "rule_id": f["rule_id"],
        "file": f["file"],
        "line": f["line"],
        "title": f["title"],
        "original_severity": f["severity"],
        "verdict": verdict,
        "priority": priority,
        "reason": reason,
        "remediation": REMEDIATION.get(f["rule_id"], "Review and fix according to the CWE guidance."),
        "engine": "heuristic-agent",
        "trace": trace,
    }
