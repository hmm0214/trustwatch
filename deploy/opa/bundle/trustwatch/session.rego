# Session-level policy, used by the Policy Administrator (session-controller)
# when the Risk Engine re-scores a session outside of any request
# (event-driven / periodic / heartbeat sweep). Resource-independent.
package trustwatch.session

import rego.v1

pol := data.trustwatch.policy

r_t := object.get(input, ["risk", "score"], 0)

overridden if {
	o := input.risk.override
	is_string(o)
	o != ""
}

default action := "none"

action := "revoke" if overridden

else := "revoke" if r_t >= pol.thresholds.revoke

else := "restrict" if r_t >= pol.thresholds.restrict

result := {"action": action, "r_t": r_t, "thresholds": pol.thresholds}
