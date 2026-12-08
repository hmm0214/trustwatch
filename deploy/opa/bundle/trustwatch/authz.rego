# TrustWatch access policy (Policy Engine, decision half).
# OPA never computes risk: input.risk.score comes from the Risk Engine.
#
# Mode A (baseline): authentication + RBAC only, allow until token expiry.
# Mode B (continuous): RBAC + ABAC device/LoA requirements + risk bands.
#
# Risk bands (data.trustwatch.policy.thresholds), see docs/policy.md:
#   R_t   = session risk (sensitivity-independent)
#   R_eff = min(100, R_t + k * S)   (S = resource sensitivity)
#   REVOKE   : R_t >= revoke  or critical override        -> session killed
#   RESTRICT : R_t >= restrict                             -> session limited to S <= restrict_max_sensitivity
#   DENY     : R_eff >= restrict (but R_t below)           -> this request only
#   STEP_UP  : R_eff >= step_up, or LoA below resource min -> 401 acr=gold (unless LoA2 is fresh)
#   MONITOR  : R_eff >= monitor                            -> allowed, flagged
package trustwatch.authz

import rego.v1

resource := data.trustwatch.resources[input.resource.id]

pol := data.trustwatch.policy

mode_b if input.context.mode == "B"

authenticated if input.subject.authenticated == true

role_permitted if {
	some r in input.subject.roles
	r in resource.roles
}

sensitivity := s if {
	s := resource.sensitivity
} else := 0

req := object.get(pol.requirements, input.resource.id, {})

# ------------------------------------------------------------ hard denials (both modes)
deny_reasons contains "resource:unknown" if not resource

deny_reasons contains "authn:required" if {
	resource
	not resource.anonymous
	not authenticated
}

deny_reasons contains "rbac:role_not_permitted" if {
	resource
	authenticated
	not role_permitted
}

# ABAC device requirements (mode B): independent of risk score
deny_reasons contains "device:unmanaged" if {
	mode_b
	authenticated
	object.get(req, "managed", false)
	not input.device.managed
}

deny_reasons contains "device:noncompliant" if {
	mode_b
	authenticated
	object.get(req, "compliant", false)
	not input.device.compliant
}

heartbeat_missing_action := object.get(pol, "heartbeat_missing_action", "step_up")

deny_reasons contains "device:heartbeat_missing" if {
	mode_b
	authenticated
	object.get(req, "heartbeat", false)
	input.device.heartbeat == "NONE"
}

deny_reasons contains "device:heartbeat_missing" if {
	mode_b
	authenticated
	object.get(req, "heartbeat", false)
	input.device.heartbeat == "MISSING"
	heartbeat_missing_action == "deny"
}

# heartbeat_missing_action = "step_up" (default, ADR-7): a silent device agent is challenged, not refused.
# Only an MFA done after the agent went silent, in the same bound context, answers it:
# the user whose laptop slept recovers, malware that killed the agent has no second factor,
# and an MFA from before the silence (still "fresh" for the risk band) does not count.
step_up_reasons contains "device:heartbeat_missing" if {
	mode_b
	authenticated
	object.get(req, "heartbeat", false)
	input.device.heartbeat == "MISSING"
	heartbeat_missing_action == "step_up"
	not mfa_after_silence
}

# ADR-8: an unregistered device needs a second factor for anything above public.
# Mode B logs in at LoA1 (ADR-1), so without this rule a phished password plus the
# attacker's own machine was stopped only because R_eff landed exactly on the step-up
# band (E2, A9). A new device of the real user costs one MFA (the user can answer it).
step_up_reasons contains "device:unregistered_needs_mfa" if {
	mode_b
	authenticated
	sensitivity >= 1
	not input.device.registered
	not loa2_bound
}

loa2_bound if {
	loa >= 2
	not object.get(input, ["risk", "binding_broken"], false)
}

mfa_after_silence if {
	loa >= 2
	object.get(input.subject, "auth_age_s", 1e9) < object.get(input.device, "heartbeat_age_s", 0)
	not object.get(input, ["risk", "binding_broken"], false)
}

# ------------------------------------------------------------ risk (mode B)
r_t := object.get(input, ["risk", "score"], 0)

r_eff := min([100, r_t + (pol.sensitivity_weight * sensitivity)])

revoke_reasons contains "session:revoked" if {
	mode_b
	input.session.revoked
}

revoke_reasons contains sprintf("risk:override:%s", [o]) if {
	mode_b
	o := input.risk.override
	is_string(o)
	o != ""
}

revoke_reasons contains "risk:session_above_revoke" if {
	mode_b
	r_t >= pol.thresholds.revoke
}

restricted_session if {
	mode_b
	r_t >= pol.thresholds.restrict
}

restricted_session if {
	mode_b
	is_number(input.session.restricted_max)
}

restrict_max := m if {
	m := input.session.restricted_max
	is_number(m)
} else := pol.restrict_max_sensitivity

# RESTRICT = public-only until a fresh, still-bound step-up; the step-up never
# overrides a per-request risk denial (R_eff >= restrict band).
restricted_ok if sensitivity <= restrict_max

restricted_ok if {
	fresh_step_up
	count(risk_deny_reasons) == 0
}

risk_deny_reasons contains "risk:too_high_for_resource" if {
	mode_b
	r_eff >= pol.thresholds.restrict
}

loa := object.get(input.subject, "loa", 1)

# A recent MFA only excuses the step-up band if the session is still bound to
# the context where that MFA happened (no device mismatch / UA change / replay).
fresh_step_up if {
	loa >= 2
	object.get(input.subject, "auth_age_s", 1e9) <= pol.step_up_fresh_s
	not object.get(input, ["risk", "binding_broken"], false)
}

step_up_reasons contains "loa:below_resource_minimum" if {
	mode_b
	loa < object.get(req, "min_loa", 1)
}

step_up_reasons contains "risk:step_up_band" if {
	mode_b
	r_eff >= pol.thresholds.step_up
	not fresh_step_up
}

monitor_reasons contains "risk:monitor_band" if {
	mode_b
	r_eff >= pol.thresholds.monitor
}

# ------------------------------------------------------------ decision (most severe wins)
default verdict := {"decision": "ALLOW", "allow": true, "session_action": "none", "reasons": []}

verdict := {"decision": "DENY", "allow": false, "session_action": "none", "reasons": deny_reasons} if {
	count(deny_reasons) > 0
	count(revoke_reasons) == 0
} else := {"decision": "REVOKE", "allow": false, "session_action": "revoke", "reasons": revoke_reasons} if {
	count(revoke_reasons) > 0
} else := {
	"decision": "RESTRICT",
	"allow": true,
	"session_action": "restrict",
	"reasons": {"risk:session_restricted"},
} if {
	restricted_session
	restricted_ok
} else := {
	# above the ceiling a restricted session is challenged, not just refused:
	# the real user can recover with MFA, a token thief or local malware cannot
	"decision": "STEP_UP",
	"allow": false,
	"session_action": "restrict",
	"reasons": {"risk:session_restricted"},
} if {
	restricted_session
} else := {"decision": "DENY", "allow": false, "session_action": "none", "reasons": risk_deny_reasons} if {
	count(risk_deny_reasons) > 0
} else := {"decision": "STEP_UP", "allow": false, "session_action": "none", "reasons": step_up_reasons} if {
	count(step_up_reasons) > 0
} else := {"decision": "MONITOR", "allow": true, "session_action": "none", "reasons": monitor_reasons} if {
	count(monitor_reasons) > 0
}

result := {
	"decision": verdict.decision,
	"allow": verdict.allow,
	"session_action": verdict.session_action,
	"reasons": sort([r | some r in verdict.reasons]),
	"resource": input.resource.id,
	"sensitivity": sensitivity,
	"r_t": r_t,
	"r_eff": r_eff,
	"step_up_acr": pol.step_up_acr,
}
