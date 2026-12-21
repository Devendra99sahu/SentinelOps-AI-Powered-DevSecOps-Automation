"""LLM-powered triage agent (OpenAI function calling).

Enabled automatically when OPENAI_API_KEY is set and the `openai` package is
installed. Works with any OpenAI-compatible endpoint via OPENAI_BASE_URL, e.g.
a free local model with Ollama:  OPENAI_BASE_URL=http://localhost:11434/v1
OPENAI_API_KEY=ollama OPENAI_MODEL=llama3.1

The agent gets the finding, can call the context tools in tools.py as many
times as it needs (bounded), and must finish with `submit_verdict`.
Analyst feedback is injected as few-shot examples - that is how the agent is
"trained" to filter the false positives this team cares about.
"""
from __future__ import annotations

import json
import os

from . import tools

MAX_STEPS = 6

SYSTEM_PROMPT = """You are a senior application-security engineer triaging SAST alerts in a CI/CD pipeline.
For each alert decide if it is a real, exploitable issue (true_positive), noise (false_positive), or
needs a human (needs_review). Use the tools to gather evidence BEFORE deciding: check whether the code
is test code, whether it is reachable from an HTTP route, whether user input flows into it, and whether
the surrounding code is security-sensitive. Be strict about false positives: only dismiss an alert when
the evidence clearly shows it is not exploitable. Priorities: P1 = exploitable & internet-facing,
P2 = real issue needing fix this sprint, P3 = low-impact real issue, P4 = noise/informational.
Finish by calling submit_verdict exactly once with a short evidence-based reason."""


def available() -> bool:
    if not os.environ.get("OPENAI_API_KEY"):
        return False
    try:
        import openai  # noqa: F401
    except ImportError:
        return False
    return True


def make_client():
    from openai import OpenAI

    return OpenAI(base_url=os.environ.get("OPENAI_BASE_URL") or None)


def _few_shot() -> str:
    fb = tools.load_feedback()[-8:]
    if not fb:
        return ""
    lines = ["Previous analyst decisions you must stay consistent with:"]
    for d in fb:
        lines.append(f"- {d['rule_id']} in {d['file']} `{d.get('code', '')[:80]}` => {d['verdict']}: {d['reason']}")
    return "\n".join(lines)


def triage_finding(f: dict, client=None, model: str | None = None) -> dict:
    client = client or make_client()
    model = model or os.environ.get("OPENAI_MODEL", "gpt-4o-mini")
    alert = {k: f[k] for k in ("rule_id", "rule_name", "title", "severity", "confidence", "file", "line", "cwe")}
    alert["cwe_description"] = tools.cwe_info(f.get("cwe"))
    messages = [
        {"role": "system", "content": SYSTEM_PROMPT + "\n\n" + _few_shot()},
        {"role": "user", "content": "Triage this alert:\n" + json.dumps(alert, indent=2)},
    ]
    trace = []
    for _ in range(MAX_STEPS):
        resp = client.chat.completions.create(model=model, messages=messages, tools=tools.TOOL_SCHEMAS,
                                              tool_choice="auto", temperature=0)
        msg = resp.choices[0].message
        calls = msg.tool_calls or []
        if not calls:
            messages.append({"role": "assistant", "content": msg.content or ""})
            messages.append({"role": "user", "content": "Call submit_verdict now."})
            continue
        messages.append({"role": "assistant", "content": msg.content or "",
                         "tool_calls": [{"id": c.id, "type": "function",
                                         "function": {"name": c.function.name, "arguments": c.function.arguments}}
                                        for c in calls]})
        for c in calls:
            args = json.loads(c.function.arguments or "{}")
            if c.function.name == "submit_verdict":
                trace.append({"tool": "submit_verdict", "args": args})
                return {
                    "finding_id": f["id"], "rule_id": f["rule_id"], "file": f["file"], "line": f["line"],
                    "title": f["title"], "original_severity": f["severity"],
                    "verdict": args["verdict"], "priority": args.get("priority", "P3"),
                    "reason": args.get("reason", ""), "remediation": args.get("remediation", ""),
                    "engine": f"llm:{model}", "trace": trace,
                }
            fn = tools.TOOL_FUNCS.get(c.function.name)
            try:
                obs = fn(**args) if fn else {"error": "unknown tool"}
            except Exception as exc:  # tool errors are fed back to the model
                obs = {"error": str(exc)}
            trace.append({"tool": c.function.name, "args": args, "observation": obs})
            messages.append({"role": "tool", "tool_call_id": c.id, "content": json.dumps(obs)[:4000]})
    raise RuntimeError("LLM agent did not reach a verdict within the step budget")
