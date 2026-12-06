# TrustWatch access policy (Policy Engine, decision part).
# OPA never computes risk itself: risk arrives in input.risk from the Risk Engine.
# Week 1: RBAC by resource (mode A baseline). Risk/device/LoA rules are added in week 4.
package trustwatch.authz

import rego.v1

resource := data.trustwatch.resources[input.resource.id]

authenticated if input.subject.authenticated == true

role_permitted if {
	some r in input.subject.roles
	r in resource.roles
}

# ---- deny reasons (each is an explainable rule id) ----
reasons contains "resource:unknown" if not resource

reasons contains "authn:required" if {
	resource
	not resource.anonymous
	not authenticated
}

reasons contains "rbac:role_not_permitted" if {
	resource
	authenticated
	not role_permitted
}

# ---- decision ----
default decision := "DENY"

decision := "ALLOW" if count(reasons) == 0

result := {
	"decision": decision,
	"reasons": sort([r | some r in reasons]),
	"resource": input.resource.id,
	"sensitivity": object.get(resource, "sensitivity", null),
}
