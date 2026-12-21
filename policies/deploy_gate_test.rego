package supplychain.gate_test

import rego.v1

import data.supplychain.gate

clean := {
	"artifact": {"signature": {"signature_valid": true, "trusted_signer": true, "digest_match": true, "sbom_match": true}},
	"sbom": {"present": true, "valid": true, "drift": {"added": []}},
	"vulnerabilities": [],
	"triage": {"items": []},
	"dast": {"confirmed": []},
	"iac": {"blocking_failures": 0},
	"supply_chain": {"typosquats": []},
	"policy": {"exceptions": []},
}

test_clean_release_is_allowed if {
	gate.allow with input as clean
}

test_unsigned_is_denied if {
	inp := json.patch(clean, [{"op": "replace", "path": "/artifact/signature/signature_valid", "value": false}])
	not gate.allow with input as inp
}

test_tampered_digest_is_denied if {
	inp := json.patch(clean, [{"op": "replace", "path": "/artifact/signature/digest_match", "value": false}])
	"artifact digest does not match the signed digest (tampering)" in gate.deny with input as inp
}

test_high_cve_with_fix_is_denied if {
	vuln := {"id": "CVE-X", "package": "flask", "installed": "1", "fixed_in": "2", "severity": "high"}
	inp := json.patch(clean, [{"op": "replace", "path": "/vulnerabilities", "value": [vuln]}])
	not gate.allow with input as inp
}

test_waived_cve_is_allowed if {
	vuln := {"id": "CVE-X", "package": "flask", "installed": "1", "fixed_in": "2", "severity": "high"}
	waiver := {"id": "CVE-X", "expires": "2099-01-01T00:00:00Z", "reason": "test"}
	inp := json.patch(clean, [
		{"op": "replace", "path": "/vulnerabilities", "value": [vuln]},
		{"op": "replace", "path": "/policy/exceptions", "value": [waiver]},
	])
	gate.allow with input as inp
}

test_expired_waiver_is_denied if {
	vuln := {"id": "CVE-X", "package": "flask", "installed": "1", "fixed_in": "2", "severity": "high"}
	waiver := {"id": "CVE-X", "expires": "2000-01-01T00:00:00Z", "reason": "test"}
	inp := json.patch(clean, [
		{"op": "replace", "path": "/vulnerabilities", "value": [vuln]},
		{"op": "replace", "path": "/policy/exceptions", "value": [waiver]},
	])
	not gate.allow with input as inp
}

test_typosquat_is_denied if {
	inp := json.patch(clean, [{"op": "replace", "path": "/supply_chain/typosquats", "value": [{"package": "reqeusts", "looks_like": "requests"}]}])
	not gate.allow with input as inp
}

test_medium_cve_only_warns if {
	vuln := {"id": "CVE-M", "package": "jinja2", "installed": "1", "fixed_in": "2", "severity": "medium"}
	inp := json.patch(clean, [{"op": "replace", "path": "/vulnerabilities", "value": [vuln]}])
	gate.allow with input as inp
	count(gate.warn) == 1 with input as inp
}
