package trustwatch.authz_test

import rego.v1

import data.trustwatch.authz

subj(roles) := {"authenticated": true, "roles": roles}

anon := {"authenticated": false, "roles": []}

req(s, res) := {"subject": s, "resource": {"id": res}}

# E1 RBAC matrix: role x resource
test_employee_matrix if {
	authz.result.decision == "ALLOW" with input as req(subj(["employee"]), "public")
	authz.result.decision == "ALLOW" with input as req(subj(["employee"]), "internal")
	authz.result.decision == "DENY" with input as req(subj(["employee"]), "sensitive")
	authz.result.decision == "DENY" with input as req(subj(["employee"]), "admin")
}

test_manager_matrix if {
	authz.result.decision == "ALLOW" with input as req(subj(["employee", "manager"]), "sensitive")
	authz.result.decision == "DENY" with input as req(subj(["employee", "manager"]), "admin")
}

test_admin_matrix if {
	authz.result.decision == "ALLOW" with input as req(subj(["employee", "admin"]), "admin")
	authz.result.decision == "ALLOW" with input as req(subj(["employee", "admin"]), "sensitive")
}

test_anonymous_public_only if {
	authz.result.decision == "ALLOW" with input as req(anon, "public")
	r := authz.result with input as req(anon, "internal")
	r.decision == "DENY"
	"authn:required" in r.reasons
}

test_unknown_resource_denied if {
	r := authz.result with input as req(subj(["admin"]), "nope")
	r.decision == "DENY"
	r.reasons == ["resource:unknown"]
}

test_deny_explains_rule if {
	r := authz.result with input as req(subj(["employee"]), "admin")
	r.reasons == ["rbac:role_not_permitted"]
	r.sensitivity == 3
}
