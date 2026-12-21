# Week-wise plan → implementation map

The project brief's 4-week plan, with the files that implement each task and how to demonstrate it at each review.

## Week 1 - Foundations

| Task | Implementation | Demo |
|---|---|---|
| Hardened CI/CD with least-privilege IAM | `.github/workflows/devsecops.yml` (`permissions: {}`, per-job scopes, SHA-pinned actions, `persist-credentials: false`, checksum-verified tools); `iac/terraform/main.tf` (GitHub OIDC → AWS role limited to `refs/heads/main`, ECR push to one repo only) | Show the `permissions:` blocks; `checkov -d iac/terraform` → 0 failures |
| SBOM on every commit | `devsecops/sbom.py`, `sbom` job (Syft → CycloneDX), validation + drift vs `security/sbom-baseline.json` | `python -m devsecops sbom` |
| Sigstore Cosign signing | `build-sign` job: `cosign sign` + `cosign attest --type cyclonedx` by digest (keyless OIDC); `devsecops/signing.py` for local signing | `python -m devsecops sign`; `cosign verify …` on the GHCR image |

## Week 2 - Agentic AI triage + policy

| Task | Implementation | Demo |
|---|---|---|
| Agentic AI assistant for SAST triage | `devsecops/triage/llm.py` (OpenAI function-calling agent), `heuristics.py` (offline agent), `tools.py` | `python -m devsecops triage`; expand agent traces in the dashboard |
| Train AI to filter false positives | Feedback memory → rules + few-shot (`python -m devsecops feedback …`) | Mark a finding, rerun triage, decision changes |
| OPA zero-trust automation | `policies/deploy_gate.rego` + `deploy_gate_test.rego`, `policy-gate` job | `opa test policies/ -v`; gate reasons |

**Mid-project review checklist**
- [x] Automated SBOM generation and dependency scanning operational
- [x] Cryptographic artifact signing via Sigstore verified
- [x] Agentic AI triaging and reducing SAST false positives (13 → 4 actionable on the demo app)

## Week 3 - Dynamic testing, IaC, auto-remediation

| Task | Implementation | Demo |
|---|---|---|
| AI-driven DAST from PR changes | `devsecops/dast/generator.py`, `dast` job (live gunicorn target) | change one route, `python -m devsecops dast --base HEAD~1` |
| IaC scanning | `devsecops/iac.py`, `iac` job (Checkov), enforced vs report-only targets | `python -m devsecops iac` |
| Dependency update bot with sandboxed PRs | `devsecops/depbot.py`, `.github/workflows/dependency-bot.yml` | `python -m devsecops depbot` |

## Week 4 - Consolidation & adversarial validation

| Task | Implementation | Demo |
|---|---|---|
| Unified CNAPP dashboard | `devsecops/dashboard.py` → `reports/dashboard.html` | open the dashboard |
| Supply-chain red-team exercise | `devsecops/redteam.py` (RT-1 typosquat injection, RT-2 tampering, RT-3 forged signature, RT-4 SBOM swap) | `python -m devsecops redteam` |
| Deployment policies enforcing crypto verification | `policy-gate` (cosign verify + verify-attestation → OPA), `deploy` job (digest-pinned manifest), `policies/k8s_workload.rego`, `deploy/k8s/cluster-image-policy.yaml` | show a run where deploy is skipped because the gate denied |

**Final review checklist**
- [x] End-to-end secure software supply chain pipeline validated
- [x] Agentic AI alert triage and automated testing functional
- [x] Supply chain resilience and SBOM audit report finalized (`python -m devsecops audit`)
