# Zero-trust deployment gate (Policy-as-Code).
#
# Every release candidate is denied by default unless ALL evidence produced by
# the pipeline is present and clean. Input document is built by
# `python -m devsecops gate` (see devsecops/policy.py for the schema).
#
#   opa eval -d policies/ -i reports/gate-input.json "data.supplychain.gate.decision"
package supplychain.gate

import rego.v1

blocking_severities := {"critical", "high"}

# ------------------------------------------------------------------ helpers
waived(vuln_id) if {
	some e in input.policy.exceptions
	e.id == vuln_id
	time.parse_rfc3339_ns(e.expires) > time.now_ns()
}

# ------------------------------------------------------------------ provenance
deny contains "artifact is not signed or the signature is invalid" if {
	not input.artifact.signature.signature_valid
}

deny contains "artifact was signed by an untrusted identity" if {
	input.artifact.signature.signature_valid
	not input.artifact.signature.trusted_signer
}

deny contains "artifact digest does not match the signed digest (tampering)" if {
	not input.artifact.signature.digest_match
}

deny contains "SBOM does not match the signed SBOM attestation" if {
	input.artifact.signature.sbom_match == false
}

# ------------------------------------------------------------------ SBOM
deny contains "no SBOM was produced for this artifact" if {
	not input.sbom.present
}

deny contains "SBOM failed CycloneDX validation" if {
	input.sbom.present
	not input.sbom.valid
}

# ------------------------------------------------------------------ vulnerabilities
deny contains msg if {
	some v in input.vulnerabilities
	v.severity in blocking_severities
	v.fixed_in != null
	not waived(v.id)
	msg := sprintf("%s %s in %s@%s (fix available: %s)", [upper(v.severity), v.id, v["package"], v.installed, v.fixed_in])
}

warn contains msg if {
	some v in input.vulnerabilities
	v.severity == "medium"
	msg := sprintf("medium %s in %s@%s", [v.id, v["package"], v.installed])
}

# ------------------------------------------------------------------ AI triage / DAST / IaC
deny contains msg if {
	some t in input.triage.items
	t.verdict == "true_positive"
	t.priority == "P1"
	msg := sprintf("P1 code vulnerability %s at %s:%d (%s)", [t.rule_id, t.file, t.line, t.reason])
}

deny contains msg if {
	some d in input.dast.confirmed
	msg := sprintf("DAST confirmed exploitable %s in handler '%s'", [d.category, d.handler])
}

deny contains msg if {
	input.iac.blocking_failures > 0
	msg := sprintf("%d IaC misconfiguration(s) in enforced Terraform", [input.iac.blocking_failures])
}

# ------------------------------------------------------------------ supply chain
deny contains msg if {
	some t in input.supply_chain.typosquats
	msg := sprintf("possible typosquatted dependency '%s' (looks like '%s')", [t["package"], t.looks_like])
}

warn contains msg if {
	some c in input.sbom.drift.added
	msg := sprintf("new dependency since baseline: %s", [c])
}

# ------------------------------------------------------------------ decision
default allow := false

allow if count(deny) == 0

decision := {
	"allow": allow,
	"deny": deny,
	"warn": warn,
}
