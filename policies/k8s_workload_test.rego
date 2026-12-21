package k8s.workload_test

import rego.v1

import data.k8s.workload

good := {"spec": {"template": {"spec": {
	"securityContext": {"runAsNonRoot": true},
	"containers": [{
		"name": "web",
		"image": "ghcr.io/x/y@sha256:abc",
		"securityContext": {"allowPrivilegeEscalation": false, "readOnlyRootFilesystem": true, "privileged": false},
		"resources": {"limits": {"memory": "256Mi"}},
	}],
}}}}

test_hardened_workload_passes if {
	count(workload.deny) == 0 with input as good
}

test_tag_instead_of_digest_is_denied if {
	bad := json.patch(good, [{"op": "replace", "path": "/spec/template/spec/containers/0/image", "value": "ghcr.io/x/y:latest"}])
	count(workload.deny) == 1 with input as bad
}

test_privileged_is_denied if {
	bad := json.patch(good, [{"op": "replace", "path": "/spec/template/spec/containers/0/securityContext/privileged", "value": true}])
	count(workload.deny) == 1 with input as bad
}
