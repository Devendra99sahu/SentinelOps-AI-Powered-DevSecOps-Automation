# Results & Screenshots

Captured from real runs of the project on 14 Dec 2026 (local machine, Syft + Checkov + OPA installed,
offline vulnerability snapshot). Regenerate any of them with the command shown in each terminal screenshot.

## Security dashboard (`reports/dashboard.html`)
| File | What it shows |
|---|---|
| `00_dashboard_full_page.png` | Entire CNAPP dashboard, top to bottom |
| `02_dashboard_overview.png` | Gate banner (BLOCKED) + KPI tiles |
| `03_dashboard_policy_gate.png` | OPA deny / warn reasons |
| `04_dashboard_ai_triage.png` | AI triage: 13 raw SAST alerts → 4 actionable, 9 false positives filtered |
| `05_dashboard_ai_agent_trace.png` | The agent's tool-call trace behind the SQL-injection P1 verdict |
| `06_dashboard_sbom_and_cves.png` | CycloneDX SBOM + context-aware CVE priorities |
| `07_dashboard_signature_and_dast.png` | Signature/provenance checks + DAST-confirmed vulnerabilities |
| `08_dashboard_depbot_and_redteam.png` | Dependency bot proposal + red-team results |
| `09_dashboard_iac.png` | Terraform findings (enforced vs report-only) |
| `18_dashboard_after_fixes_allowed.png` | Same dashboard after remediation: deployment ALLOWED |

## Terminal runs
| File | Command |
|---|---|
| `01_full_pipeline_run.png` | `python -m devsecops all` |
| `10_unit_tests_pytest.png` | `python -m pytest -v` (20 passed) |
| `11_opa_policy_tests.png` | `opa test policies/ -v` (11/11 pass) |
| `12_ai_triage_feedback_learning.png` | Teaching the triage agent with analyst feedback |
| `13_change_aware_dast.png` | DAST tests generated only for the route changed in a commit |
| `14_dependency_bot_sandbox.png` | `python -m devsecops depbot` (sandbox validation passed) |
| `15_redteam_exercise.png` | `python -m devsecops redteam` (4/4 attacks blocked) |
| `16_iac_checkov_scan.png` | Checkov: hardened Terraform 37/37 pass, insecure example 33 fails |
| `17_gate_allow_after_fixes.png` | Full pipeline after applying `docs/MAKE-IT-GREEN.md` |

## Reports
| File | Source |
|---|---|
| `20_redteam_report.png` | `reports/redteam-report.md` |
| `21_audit_report.png` | `reports/audit-report.md` (Supply-Chain Resilience & SBOM Audit Report) |
| `22_ai_triage_summary.png` | `reports/triage-summary.md` (also the GitHub Actions job summary) |

## Key code
| File | Shows |
|---|---|
| `30_code_github_actions_least_privilege.png` | Workflow header: `permissions: {}`, pinned tools, test job |
| `31_code_cosign_keyless_signing.png` | Build → push → Cosign keyless sign + SBOM attestation job |
| `32_code_opa_deploy_gate.png` | Zero-trust deploy policy in Rego |
| `33_code_ai_agent_tools.png` | LLM triage agent (function calling + few-shot feedback) |
| `34_code_generated_dast_suite.png` | An auto-generated DAST test suite |
| `35_code_terraform_oidc_role.png` | Least-privilege GitHub OIDC → AWS role (main branch only, ECR push only) |

> Note: these are local runs. GitHub Actions screenshots (workflow graph, job summary, signed image in GHCR)
> can be added after the first run on GitHub.
