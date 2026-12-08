package trustwatch.authz_b_test

import rego.v1

import data.trustwatch.authz
import data.trustwatch.session

good_device := {"registered": true, "managed": true, "compliant": true}

bob := {"authenticated": true, "roles": ["employee", "manager"], "loa": 2, "auth_age_s": 3600}

carol := {"authenticated": true, "roles": ["employee", "admin"], "loa": 2, "auth_age_s": 3600}

alice := {"authenticated": true, "roles": ["employee"], "loa": 2, "auth_age_s": 3600}

b(subject, res, risk, device, sess) := {
	"subject": subject, "resource": {"id": res},
	"context": {"mode": "B"}, "risk": risk, "device": device, "session": sess,
}

ok_sess := {"revoked": false, "restricted_max": null}

risk(s) := {"score": s, "override": null}

d(inp) := x if {
	x := authz.result.decision with input as inp
}

test_clean_session_allowed if {
	d(b(bob, "sensitive", risk(0), good_device, ok_sess)) == "ALLOW"
}

test_same_risk_different_resource if {
	# R_t = 25: public 25 ALLOW, internal 35 MONITOR, sensitive 45 MONITOR
	d(b(bob, "public", risk(25), good_device, ok_sess)) == "ALLOW"
	d(b(bob, "internal", risk(25), good_device, ok_sess)) == "MONITOR"

	# R_t = 35: public MONITOR, sensitive 55 -> STEP_UP (LoA2 not fresh)
	d(b(bob, "public", risk(35), good_device, ok_sess)) == "MONITOR"
	d(b(bob, "sensitive", risk(35), good_device, ok_sess)) == "STEP_UP"
}

test_fresh_step_up_is_not_asked_again if {
	fresh := object.union(bob, {"auth_age_s": 60})
	d(b(fresh, "sensitive", risk(35), good_device, ok_sess)) == "MONITOR"
}

test_fresh_mfa_does_not_excuse_broken_binding if {
	fresh := object.union(bob, {"auth_age_s": 60})
	d(b(fresh, "sensitive", {"score": 35, "override": null, "binding_broken": true}, good_device, ok_sess)) == "STEP_UP"
}

test_loa1_must_step_up_for_sensitive if {
	r := authz.result with input as b(object.union(bob, {"loa": 1}), "sensitive", risk(0), good_device, ok_sess)
	r.decision == "STEP_UP"
	r.reasons == ["loa:below_resource_minimum"]
	r.step_up_acr == "gold"
}

test_resource_escalation_from_unmanaged_device_denied if {
	# A7: admin role, MFA, low risk, but unmanaged device -> DENY, not risk based
	r := authz.result with input as b(carol, "admin", risk(5), {"registered": true, "managed": false, "compliant": true}, ok_sess)
	r.decision == "DENY"
	"device:unmanaged" in r.reasons
}

test_role_still_enforced_at_low_risk if {
	d(b(alice, "admin", risk(0), good_device, ok_sess)) == "DENY"
}

test_high_eff_risk_denies_request_only if {
	# R_t 50 is below restrict but admin R_eff = 80 -> DENY this request, no session action
	r := authz.result with input as b(carol, "admin", risk(50), good_device, ok_sess)
	r.decision == "DENY"
	r.session_action == "none"
	r.reasons == ["risk:too_high_for_resource"]
}

test_restrict_band_limits_session if {
	low := authz.result with input as b(bob, "public", risk(75), good_device, ok_sess)
	low.decision == "RESTRICT"
	low.allow == true
	low.session_action == "restrict"
	mid := authz.result with input as b(bob, "internal", risk(75), good_device, ok_sess)
	mid.decision == "STEP_UP"
	mid.allow == false
	mid.session_action == "restrict"
}

test_restricted_flag_persists_after_risk_drops if {
	r := authz.result with input as b(bob, "internal", risk(10), good_device, {"revoked": false, "restricted_max": 0})
	r.decision == "STEP_UP"
	r.allow == false
	r.reasons == ["risk:session_restricted"]
}

fresh_bob := object.union(bob, {"auth_age_s": 30})

test_fresh_bound_step_up_lifts_restriction if {
	r := authz.result with input as b(fresh_bob, "sensitive", risk(10), good_device, {"revoked": false, "restricted_max": 0})
	r.decision == "RESTRICT"
	r.allow == true
}

test_step_up_does_not_lift_restriction_when_binding_broken if {
	inp := object.union(
		b(fresh_bob, "internal", risk(10), good_device, {"revoked": false, "restricted_max": 0}),
		{"risk": {"score": 10, "override": null, "binding_broken": true}},
	)
	r := authz.result with input as inp
	r.decision == "STEP_UP"
}

test_step_up_does_not_override_risk_denial_when_restricted if {
	r := authz.result with input as b(fresh_bob, "sensitive", risk(75), good_device, ok_sess)
	r.allow == false
}

test_revoke_band if {
	r := authz.result with input as b(bob, "public", risk(90), good_device, ok_sess)
	r.decision == "REVOKE"
	r.session_action == "revoke"
}

test_override_revokes_even_at_public if {
	r := authz.result with input as b(bob, "public", {"score": 100, "override": "token_replay_confirmed"}, good_device, ok_sess)
	r.decision == "REVOKE"
	"risk:override:token_replay_confirmed" in r.reasons
}

test_empty_override_ignored if {
	d(b(bob, "public", {"score": 0, "override": ""}, good_device, ok_sess)) == "ALLOW"
}

test_revoked_session_wins_over_rbac if {
	d(b(alice, "admin", risk(0), good_device, {"revoked": true, "restricted_max": null})) == "REVOKE"
}

test_mode_a_ignores_risk_and_device if {
	inp := {
		"subject": carol, "resource": {"id": "admin"}, "context": {"mode": "A"},
		"risk": risk(99), "device": {"managed": false, "compliant": false},
		"session": {"revoked": true},
	}
	d(inp) == "ALLOW"
}

test_session_policy if {
	session.action == "none" with input as {"risk": risk(60)}
	session.action == "restrict" with input as {"risk": risk(70)}
	session.action == "revoke" with input as {"risk": risk(85)}
	session.action == "revoke" with input as {"risk": {"score": 10, "override": "session_revoked"}}
}

# ---- heartbeat MISSING: step_up (default, ADR-7) or deny (E4b comparison)
silent_device(age) := object.union(good_device, {"heartbeat": "MISSING", "heartbeat_age_s": age})

step_up_policy := object.union(data.trustwatch.policy, {"heartbeat_missing_action": "step_up"})

deny_policy := object.union(data.trustwatch.policy, {"heartbeat_missing_action": "deny"})

test_missing_heartbeat_challenged_by_default if {
	d(b(bob, "sensitive", risk(0), silent_device(90), ok_sess)) == "STEP_UP"
}

test_missing_heartbeat_deny_option if {
	d(b(bob, "sensitive", risk(0), silent_device(90), ok_sess)) == "DENY" with data.trustwatch.policy as deny_policy
}

test_missing_heartbeat_ignored_for_internal if {
	d(b(bob, "internal", risk(0), silent_device(90), ok_sess)) == "ALLOW"
}

test_missing_heartbeat_step_up_option if {
	x := authz.result with input as b(bob, "sensitive", risk(0), silent_device(90), ok_sess)
		with data.trustwatch.policy as step_up_policy
	x.decision == "STEP_UP"
	"device:heartbeat_missing" in x.reasons
}

test_mfa_after_silence_answers_the_step_up if {
	fresh := object.union(bob, {"auth_age_s": 20})
	d(b(fresh, "sensitive", risk(0), silent_device(90), ok_sess)) == "ALLOW" with data.trustwatch.policy as step_up_policy
}

test_mfa_before_silence_does_not_count if {
	# MFA 120 s ago is still "fresh" for the risk band, but the agent went silent 90 s ago
	older := object.union(bob, {"auth_age_s": 120})
	d(b(older, "sensitive", risk(0), silent_device(90), ok_sess)) == "STEP_UP" with data.trustwatch.policy as step_up_policy
}

test_mfa_after_silence_needs_intact_binding if {
	fresh := object.union(bob, {"auth_age_s": 20})
	broken := {"score": 0, "override": null, "binding_broken": true}
	d(b(fresh, "sensitive", broken, silent_device(90), ok_sess)) == "STEP_UP" with data.trustwatch.policy as step_up_policy
}

test_no_device_still_denied_with_step_up_option if {
	none := object.union(good_device, {"heartbeat": "NONE"})
	d(b(bob, "sensitive", risk(0), none, ok_sess)) == "DENY" with data.trustwatch.policy as step_up_policy
}

# ---- unregistered device needs MFA above public (ADR-8)
no_device := {"registered": false, "managed": false, "compliant": false, "heartbeat": "NONE"}

alice_loa1 := object.union(alice, {"loa": 1})

test_unregistered_device_loa1_challenged_for_internal if {
	x := authz.result with input as b(alice_loa1, "internal", risk(0), no_device, ok_sess)
	x.decision == "STEP_UP"
	"device:unregistered_needs_mfa" in x.reasons
}

test_unregistered_device_loa1_public_allowed if {
	d(b(alice_loa1, "public", risk(0), no_device, ok_sess)) == "ALLOW"
}

test_unregistered_device_after_mfa_allowed if {
	d(b(alice, "internal", risk(0), no_device, ok_sess)) == "ALLOW"
}

test_unregistered_device_mfa_needs_intact_binding if {
	broken := {"score": 0, "override": null, "binding_broken": true}
	d(b(alice, "internal", broken, no_device, ok_sess)) == "STEP_UP"
}

test_registered_device_loa1_internal_allowed if {
	d(b(alice_loa1, "internal", risk(0), good_device, ok_sess)) == "ALLOW"
}
