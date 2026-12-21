# 🛡️ Agentic AI DevSecOps & Software Supply-Chain Security Pipeline

[![DevSecOps Supply-Chain Pipeline](https://github.com/Devendra99sahu/agentic-devsecops-pipeline/actions/workflows/devsecops.yml/badge.svg)](https://github.com/Devendra99sahu/agentic-devsecops-pipeline/actions/workflows/devsecops.yml)

A context-aware CI/CD security pipeline that:

* **generates and validates an SBOM on every commit** (Syft → CycloneDX),
* **scans it for CVEs** (Grype) and **auto-patches them** with a sandboxed dependency bot,
* uses an **agentic AI triage assistant** that investigates each SAST alert with tools
  (taint analysis, route exposure, test-code detection, learned analyst feedback) and filters false positives,
* **generates DAST attack tests from the code changes in each pull request**,
* scans **Terraform** for misconfigurations (Checkov),
* **signs container images and attests the SBOM with Sigstore Cosign** (keyless, GitHub OIDC),
* enforces a **zero-trust deploy gate in Open Policy Agent** (no signature / no SBOM / exploitable vuln ⇒ no deploy),
* runs a **supply-chain red-team exercise** (typosquat injection, artifact tampering, forged signature, SBOM swap),
* and consolidates everything into a **CNAPP-style dashboard** and an **audit report**.

> This is a practical, demonstrable implementation built for an internship
> project brief, not an enterprise product. Everything runs **locally and offline**
> with one command, and the same code runs in GitHub Actions with the real tools
> (Syft, Grype, Checkov, Cosign, OPA).

---

## ⚡ Quick start (2 minutes)

**Python 3.10 – 3.13** (the demo app pins old Flask/Werkzeug versions on purpose, and they don't run on 3.14).

macOS / Linux:
```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
python -m devsecops all          # full pipeline
open reports/dashboard.html      # (Linux: xdg-open)
```

Windows (PowerShell):
```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
python -m devsecops all
start reports\dashboard.html
```

Expected output:
```
[   SAST   ] 13 raw findings from bandit (live)
[   SBOM   ] 5 components via builtin; valid=True; drift added=0 changed=0
[   VULN   ] 7 vulnerable matches via offline-snapshot: {'critical': 0, 'high': 3, 'medium': 4, ...}
[  TRIAGE  ] 13 alerts -> 4 TP, 9 FP filtered, 0 review (69.2% noise removed) [heuristic-agent]
[   IaC    ] iac/terraform [enforce] -> 0 failed checks (builtin)
[   IaC    ] iac/insecure-examples [report] -> 8 failed checks (builtin)
[   DAST   ] 20 attack tests run, 10 succeeded -> 3 confirmed vulns: path_traversal@download, sqli@search_products, xss@greet
[   SIGN   ] shoplite-1.0.0.tar.gz sha256=95e672cd… verified=True
[  DEPBOT  ] flask: 2.2.2 -> 2.2.5  fixes CVE-2023-30861   (…and 4 more)
[ REDTEAM  ] RT-1 … RT-4  -> BLOCKED ✅ x4
[   GATE   ] deployment decision: DENY ⛔ (8 reasons)
```
The gate **denies** because the demo app *is* vulnerable. That's the expected result. See
[docs/MAKE-IT-GREEN.md](docs/MAKE-IT-GREEN.md) for the walkthrough that fixes everything and turns the gate green.

Other commands: `python -m devsecops --help`, `make test`, `python -m devsecops depbot` (patches + sandbox validation),
`python -m devsecops redteam`.

### Optional tools (auto-detected, otherwise built-in fallbacks are used)
| Tool | Used for | Fallback when missing |
|---|---|---|
| [Syft](https://github.com/anchore/syft) | SBOM | built-in CycloneDX generator |
| [Grype](https://github.com/anchore/grype) | CVE scan | offline advisory snapshot (`--online` → OSV.dev) |
| [Checkov](https://www.checkov.io) (`pip install checkov`) | IaC | built-in scanner, same check IDs |
| [OPA](https://www.openpolicyagent.org/docs/latest/#running-opa) | policy gate | Python mirror of the Rego (parity-tested) |
| `OPENAI_API_KEY` + `pip install openai` | LLM triage + payloads | deterministic heuristic agent |

**Free LLM option:** run [Ollama](https://ollama.com) locally and set
`OPENAI_BASE_URL=http://localhost:11434/v1 OPENAI_API_KEY=ollama OPENAI_MODEL=llama3.1`.

---

## 📸 Screenshots

| Dashboard | AI triage + agent trace |
|---|---|
| ![dashboard](results/02_dashboard_overview.png) | ![triage](results/04_dashboard_ai_triage.png) |
| **Full pipeline run** | **Red team: 4/4 attacks blocked** |
| ![run](results/01_full_pipeline_run.png) | ![redteam](results/15_redteam_exercise.png) |

All screenshots with descriptions: [results/](results/README.md)

## 🧱 Architecture

```mermaid
flowchart LR
    dev[Developer push / PR] --> CI{{GitHub Actions<br/>permissions: {} · SHA-pinned actions}}
    CI --> T[Unit + Rego tests]
    CI --> S[SAST<br/>Bandit]
    CI --> B[SBOM<br/>Syft CycloneDX]
    B --> V[CVE scan<br/>Grype]
    S --> AI[🤖 Agentic triage<br/>tools + LLM / heuristic]
    V --> AI
    CI --> D[🤖 Change-aware DAST<br/>tests generated from PR diff]
    CI --> I[IaC scan<br/>Checkov]
    B --> RT[Red team<br/>4 supply-chain attacks]
    T & S & B --> BS[Build image → GHCR<br/>Cosign keyless sign + SBOM attest]
    AI & D & I & RT & BS --> G[[OPA zero-trust gate]]
    G -->|allow| DEP[Deploy by signed digest<br/>+ policy-controller admission]
    G -->|deny| X[⛔ blocked]
    G --> DASH[CNAPP dashboard + audit report]
    V --> BOT[Dependency bot<br/>sandboxed PR] -.weekly.-> dev
```

More detail: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)

## ✅ Project brief → implementation

| Brief requirement | Where |
|---|---|
| Hardened CI/CD with least-privilege IAM | `.github/workflows/devsecops.yml` (`permissions: {}`, per-job scopes, SHA pins, OIDC), `iac/terraform/main.tf` (AWS OIDC role limited to `main` branch + one ECR repo) |
| SBOM on every commit (Syft / CycloneDX) | `devsecops/sbom.py`, `sbom` job; validation + drift vs `security/sbom-baseline.json` |
| Sigstore Cosign signing of images & artifacts | `build-sign` job (keyless, by digest, `cosign attest --type cyclonedx`); local in-toto bundle signing in `devsecops/signing.py` |
| Agentic AI triage of SAST output | `devsecops/triage/` (`llm.py` = OpenAI function-calling agent, `heuristics.py` = offline agent, `tools.py` = agent tools) |
| "Train" the AI to filter false positives | Analyst feedback memory: `python -m devsecops feedback --finding SAST-006 --verdict false_positive --reason "..."` → reused as rules + few-shot examples (`security/triage-feedback.json`) |
| OPA rejecting unsigned / vulnerable deployments | `policies/deploy_gate.rego` (+ tests), `policies/k8s_workload.rego`, `deploy/k8s/cluster-image-policy.yaml` |
| AI-driven DAST from PR context | `devsecops/dast/generator.py` - maps diff hunks → routes → params → attack classes, emits pytest suite |
| IaC scanning (Checkov/tfsec) | `devsecops/iac.py`, `iac/terraform` (enforced, passes 37/37 Checkov checks), `iac/insecure-examples` (report-only demo) |
| Dependency bot with sandboxed PRs | `devsecops/depbot.py`, `.github/workflows/dependency-bot.yml` |
| Unified CNAPP dashboard | `devsecops/dashboard.py` → `reports/dashboard.html` (CI artifact) |
| Red-team: compromised dependency injection | `devsecops/redteam.py` → `reports/redteam-report.md` |
| Deployment policy enforcing crypto verification before execution | `policy-gate` + `deploy` jobs, Sigstore policy-controller manifest |
| Supply-chain resilience & SBOM audit report | `python -m devsecops audit` → `reports/audit-report.md` ([sample](docs/AUDIT-REPORT-SAMPLE.md)) |

Week-by-week mapping and review checklists: [docs/WEEKLY-PLAN.md](docs/WEEKLY-PLAN.md)

## 🚀 Running it on GitHub

1. Create the repo (e.g. `agentic-devsecops-pipeline`), push this code to `main`.
2. **Settings → Actions → General → Workflow permissions**: leave *Read repository contents* (the
   workflow asks for more per job), and tick **Allow GitHub Actions to create and approve pull requests**
   (needed by the dependency bot).
3. Optional **Variables** (Settings → Secrets and variables → Actions → Variables):
   * `GATE_MODE` = `enforce` to make the gate fail the run (default `audit` = report only, run stays green)
   * `OPENAI_MODEL`, `OPENAI_BASE_URL` for the LLM agent
4. Optional **Secrets**: `OPENAI_API_KEY` (LLM triage), `DEPBOT_TOKEN` (fine-grained PAT so bot PRs trigger CI).
5. Push → open the **Actions** run → the job summary shows the AI triage table and gate decision;
   download the `security-dashboard-and-audit-evidence` artifact for the dashboard + audit report.
6. On `main`, the image is pushed to `ghcr.io/<you>/agentic-devsecops-pipeline`, signed and attested.
   Verify it yourself:
   ```bash
   cosign verify ghcr.io/<you>/agentic-devsecops-pipeline@sha256:<digest> \
     --certificate-identity "https://github.com/<you>/agentic-devsecops-pipeline/.github/workflows/devsecops.yml@refs/heads/main" \
     --certificate-oidc-issuer https://token.actions.githubusercontent.com
   ```

If your GitHub username or repo name differs, update the badge URL above, `.github/CODEOWNERS`,
`iac/terraform/variables.tf` and `deploy/k8s/*.yaml`.

## 🎬 Demo script (for the review)

1. `python -m devsecops all` → open the dashboard → walk through: red banner, KPI row, gate reasons.
2. **AI triage:** expand an "agent trace" to show the tool calls behind a decision (e.g. `PASSWORD_FIELD`
   dismissed as a field name, SQLi promoted to P1 because `user_input_flow` found `request.args → query`).
3. **Teach the agent:** `python -m devsecops feedback --finding SAST-003 --verdict false_positive --reason "demo"`
   → rerun `python -m devsecops triage` → the decision changes and cites the analyst feedback.
4. **DAST from a diff:** edit `/greet-safe` to drop `escape()`, then `git stash` / commit and run
   `python -m devsecops dast --base HEAD~1`: only the changed route is tested and the XSS is caught.
5. **Red team:** `python -m devsecops redteam` → 4/4 attacks blocked, with the reason for each.
6. **Dependency bot:** `python -m devsecops depbot` → patched versions validated in an offline sandbox venv.
7. **Policy-as-code:** `opa test policies/ -v`.

## 📁 Repository layout

```
app/                      ShopLite demo service (intentionally vulnerable target) + its unit tests
devsecops/                the pipeline toolkit (python -m devsecops …)
  sast.py sbom.py vulnscan.py iac.py signing.py policy.py depbot.py redteam.py dashboard.py audit.py
  triage/                 agentic triage: agent.py, llm.py, heuristics.py, tools.py
  dast/                   change-aware DAST test generator + payload library
policies/                 OPA Rego: deploy gate, k8s workload hardening, + Rego unit tests
iac/terraform/            hardened least-privilege AWS (OIDC role, ECR, KMS) - enforced
iac/insecure-examples/    misconfigured Terraform - report-only demo
deploy/k8s/               hardened Deployment + Sigstore ClusterImagePolicy
security/                 SBOM baseline, policy exceptions (waivers), triage feedback, SAST fixture
data/                     offline advisory snapshot, popular-package list (typosquat detection)
.github/workflows/        devsecops.yml (main pipeline), dependency-bot.yml
docs/                     architecture, weekly plan, make-it-green walkthrough, sample audit report
tests/                    toolkit tests (pytest)
```

## ⚠️ Scope & honest limitations

* The AI "training" is **feedback-driven** (stored analyst decisions applied as rules and injected as few-shot
  examples), not model fine-tuning. That's how most production triage assistants work.
* The heuristic agent's taint analysis is intra-function only; the LLM agent can reason more broadly but needs an API key.
* Local signing uses an Ed25519 key + in-toto statement to stay offline; the real Sigstore keyless flow runs in CI.
* The offline advisory snapshot covers only this project's pinned packages; CI uses Grype's live database.
* The deploy job is a demo step. Add a kubeconfig secret and `kubectl apply` for a real cluster.

## License
MIT. The vulnerable demo app exists for education only, see [SECURITY.md](SECURITY.md).
