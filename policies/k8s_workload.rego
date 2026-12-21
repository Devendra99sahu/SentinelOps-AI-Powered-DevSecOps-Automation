# Workload hardening policy for Kubernetes manifests (runs in CI before deploy,
# and can be loaded into OPA Gatekeeper / Kyverno-JSON for admission control).
#
#   opa eval -d policies/k8s_workload.rego -i deploy/k8s/deployment.yaml "data.k8s.workload.deny"
package k8s.workload

import rego.v1

containers contains c if {
	some c in input.spec.template.spec.containers
}

deny contains msg if {
	some c in containers
	not contains(c.image, "@sha256:")
	msg := sprintf("container '%s' image must be pinned by signed digest (got %s)", [c.name, c.image])
}

deny contains msg if {
	some c in containers
	c.securityContext.privileged == true
	msg := sprintf("container '%s' must not be privileged", [c.name])
}

deny contains msg if {
	some c in containers
	not c.securityContext.allowPrivilegeEscalation == false
	msg := sprintf("container '%s' must set allowPrivilegeEscalation: false", [c.name])
}

deny contains msg if {
	some c in containers
	not c.securityContext.readOnlyRootFilesystem == true
	msg := sprintf("container '%s' must use a read-only root filesystem", [c.name])
}

deny contains msg if {
	some c in containers
	not c.resources.limits.memory
	msg := sprintf("container '%s' must declare a memory limit", [c.name])
}

deny contains "pod must run as non-root (spec.securityContext.runAsNonRoot: true)" if {
	not input.spec.template.spec.securityContext.runAsNonRoot == true
}
