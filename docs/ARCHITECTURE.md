# Architecture

## Design principles

1. **Evidence, not trust.** Every stage writes machine-readable evidence (`reports/*.json`). The deploy
   decision is a pure function of that evidence, evaluated by OPA. No evidence means no deploy.
2. **Least privilege everywhere.** The workflow token starts with zero scopes; each job requests only what it
   needs (`id-token: write` exists in exactly one job). AWS access is via short-lived OIDC tokens scoped to one
   branch and one ECR repo. Secrets are exposed to single steps only.
3. **Bind everything to a digest.** Images are signed *by digest*; the SBOM is attested against that digest;
   the K8s manifest is rewritten to that digest; the cluster admission policy re-verifies it.
4. **AI assists, policy decides.** The agent prioritises and explains; the final allow/deny is deterministic Rego,
   so an LLM mistake can never silently ship a release.
5. **Runs anywhere.** Each external tool has an offline fallback so the whole pipeline can be demonstrated on a
   laptop with no accounts or API keys.

## Data flow

| Stage | Input | Output (evidence) | Tool (CI) | Fallback (local) |
|---|---|---|---|---|
| SAST | `app/` | `sast-findings.json`, SARIF → code scanning | Bandit | recorded fixture |
| SBOM | `requirements.txt` | `sbom.cdx.json`, `sbom-summary.json` (validation, drift) | Syft | built-in CycloneDX |
| CVE scan | SBOM | `vulns.json` | Grype | offline snapshot / OSV |
| AI triage | SAST + CVEs + source code | `triage.json`, `triage-summary.md` | OpenAI-compatible LLM agent | heuristic agent |
| DAST | git diff + routes | `dast.json`, generated `test_generated_dast.py` | pytest vs live gunicorn | pytest vs Flask test client |
| IaC | `iac/**.tf` | `iac.json` | Checkov | built-in rules |
| Sign | image / tarball + SBOM | `signature.json` | Cosign keyless + attest | Ed25519 in-toto bundle |
| Red team | SBOM, artifact | `redteam.json`, `redteam-report.md` | same | same |
| Gate | all evidence | `gate-input.json`, `gate-decision.json` | OPA | Python mirror |
| Report | all evidence | `dashboard.html`, `audit-report.md` | same | same |

## The triage agent

```
for each SAST alert:
    lookup_feedback()            -> learned analyst decision? apply it, cite it
    is_test_code(file)           -> never shipped?
    route_exposure(file, line)   -> inside an @app.route handler? which URL?
    user_input_flow(file, line)  -> does request.* reach this statement (AST taint)?
    security_context(file, line) -> token / secret / auth code nearby?
    decide verdict + priority (P1..P4) + remediation, keep the full tool trace
```
With an API key, the same tools are exposed to the LLM through function calling (`triage/llm.py`), and the model
chooses which to call and when to `submit_verdict`. Dependency CVEs are prioritised by reachability (is the package
imported by our code?) and fix availability.

## Change-aware DAST

`git diff -U0 <base>` → changed line ranges → AST lookup of the Flask handlers that contain them → the request
parameters each handler reads → attack classes chosen from the handler's code (SQL calls → SQLi, HTML f-strings →
XSS, `send_file`/`open` → traversal) → optional LLM payload enrichment → a parametrised pytest suite with
response oracles (DB error leakage, extra rows vs a no-match baseline, unescaped reflection, files served
outside the allowed directory). A failing test is a confirmed vulnerability.

## Gate policy (summary)

Deny if any of: unsigned / untrusted signer / digest mismatch / SBOM ≠ attested SBOM / no or invalid SBOM /
critical or high CVE with a fix available (unless an unexpired waiver exists in `security/policy-exceptions.json`) /
P1 true-positive code finding / DAST-confirmed vuln / enforced IaC failures / typosquat suspect.
Warn on medium CVEs and new dependencies since the approved baseline.
