"""Generate the provisioned Grafana dashboards (run after editing; output is committed).

    python deploy/grafana/tools/build_dashboards.py
"""
import json
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "dashboards"
PROM = {"type": "prometheus", "uid": "tw-prom"}
PG = {"type": "grafana-postgresql-datasource", "uid": "tw-pg"}
_id = [0]


def pid():
    _id[0] += 1
    return _id[0]


def ts_panel(title, targets, x, y, w=12, h=8, unit=None, stack=False, ds=PROM):
    p = {"id": pid(), "type": "timeseries", "title": title, "datasource": ds,
         "gridPos": {"x": x, "y": y, "w": w, "h": h},
         "fieldConfig": {"defaults": {"custom": {"lineWidth": 2, "fillOpacity": 10,
                                                 "stacking": {"mode": "normal" if stack else "none"}}},
                         "overrides": []},
         "options": {"legend": {"displayMode": "list", "placement": "bottom"}, "tooltip": {"mode": "multi"}},
         "targets": targets}
    if unit:
        p["fieldConfig"]["defaults"]["unit"] = unit
    return p


def prom(expr, legend, ref="A"):
    return {"refId": ref, "datasource": PROM, "expr": expr, "legendFormat": legend}


def sql(q, ref="A", fmt="table"):
    return {"refId": ref, "datasource": PG, "rawQuery": True, "editorMode": "code", "format": fmt, "rawSql": q}


def stat(title, expr, x, y, w=6, h=4):
    return {"id": pid(), "type": "stat", "title": title, "datasource": PROM,
            "gridPos": {"x": x, "y": y, "w": w, "h": h}, "targets": [prom(expr, title)],
            "options": {"reduceOptions": {"calcs": ["lastNotNull"]}, "colorMode": "value", "graphMode": "area"}}


def table(title, q, x, y, w=24, h=10):
    return {"id": pid(), "type": "table", "title": title, "datasource": PG,
            "gridPos": {"x": x, "y": y, "w": w, "h": h}, "targets": [sql(q)],
            "options": {"showHeader": True, "cellHeight": "sm"}, "fieldConfig": {"defaults": {}, "overrides": []}}


def dash(uid, title, panels, templating=None, refresh="5s", time_from="now-30m"):
    return {"uid": uid, "title": title, "tags": ["trustwatch"], "timezone": "browser", "schemaVersion": 39,
            "refresh": refresh, "time": {"from": time_from, "to": "now"}, "panels": panels,
            "templating": {"list": templating or []}, "editable": True}


def q(s: str) -> str:
    return f'histogram_quantile({s}, sum by (le) (rate(tw_decision_latency_ms_bucket{{stage="total"}}[1m])))'


# Not stacked, one fixed color per outcome: stacked series that are mostly zero drew ALLOW traffic in STEP_UP red.
OUTCOME_COLORS = {"ALLOW": "green", "MONITOR": "blue", "STEP_UP": "orange", "DENY": "purple",
                  "RESTRICT": "yellow", "REVOKE": "red"}


def outcome_panel(x, y):
    p = ts_panel("Decisions / s by outcome",
                 [prom("sum by (decision) (rate(tw_decisions_total[1m]))", "{{decision}}")], x, y, unit="reqps")
    p["fieldConfig"]["overrides"] = [
        {"matcher": {"id": "byName", "options": name},
         "properties": [{"id": "color", "value": {"mode": "fixed", "fixedColor": color}}]}
        for name, color in OUTCOME_COLORS.items()]
    return p


overview = dash("tw-overview", "TrustWatch — overview", [
    stat("Active sessions (10 min)", "tw_active_sessions", 0, 0),
    stat("Revoked sessions (deny-list)", "tw_revoked_sessions", 6, 0),
    stat("Decisions / s", "sum(rate(tw_decisions_total[1m]))", 12, 0),
    stat("ADS p95 latency (ms)", q(0.95), 18, 0),
    outcome_panel(0, 4),
    ts_panel("ADS latency (ms)", [prom(q(0.5), "p50", "A"), prom(q(0.95), "p95", "B"), prom(q(0.99), "p99", "C")],
             12, 4, unit="ms"),
    ts_panel("Latency p95 by stage (ms)", [prom('histogram_quantile(0.95, sum by (le, stage) '
                                                '(rate(tw_decision_latency_ms_bucket[1m])))', "{{stage}}")],
             0, 12, unit="ms"),
    ts_panel("Enforcement actions (per 5 min)", [prom("sum by (action, source) (increase(tw_enforcement_total[5m]))",
                                                      "{{action}} ({{source}})")], 12, 12),
    ts_panel("Risk evaluations / s by trigger", [prom("sum by (trigger) (rate(tw_risk_evaluations_total[1m]))",
                                                      "{{trigger}}")], 0, 20, unit="ops"),
    ts_panel("PIP events / s by type", [prom("sum by (type) (rate(tw_pip_events_total[1m]))", "{{type}}")],
             12, 20, unit="ops"),
    ts_panel("Decisions / s by resource and status",
             [prom("sum by (resource, status) (rate(tw_decisions_total[1m]))", "{{resource}} {{status}}")],
             0, 28, w=24, unit="reqps"),
])

def sessions_table():
    # This table refreshes with the dashboard; the sid variable's list only reloads on page load or a
    # time-range change. A data link on the sid column opens a session that started after the page loaded.
    t = table("Sessions with non-ALLOW decisions (click a sid to open its timeline)",
              "SELECT sid, username, min(ts) AS first_seen, max(ts) AS last_seen, count(*) AS requests, "
              "count(*) FILTER (WHERE decision NOT IN ('ALLOW','MONITOR')) AS refused, max(risk_score) AS max_r_t, "
              "string_agg(DISTINCT decision, ',') AS decisions FROM decisions WHERE sid IS NOT NULL AND "
              "$__timeFilter(ts) GROUP BY sid, username ORDER BY refused DESC, last_seen DESC LIMIT 50",
              0, 27, h=9)
    t["fieldConfig"]["overrides"] = [{
        "matcher": {"id": "byName", "options": "sid"},
        "properties": [{"id": "links", "value": [{
            "title": "Open this session",
            "url": "/d/tw-session/?var-sid=${__value.raw}&${__url_time_range}"}]}]}]
    return t


sid_var = {"name": "sid", "label": "Session (sid)", "type": "query", "datasource": PG, "refresh": 2,
           "query": "SELECT sid FROM decisions WHERE sid IS NOT NULL AND $__timeFilter(ts) "
                    "GROUP BY sid ORDER BY max(ts) DESC LIMIT 200",
           "definition": "recent sessions", "current": {}, "includeAll": False, "multi": False, "sort": 0}
timeline = dash("tw-session", "TrustWatch — session timeline (explainability)", [
    ts_panel("Risk R_t of the session (risk-engine evaluations) and per-request R_eff", [
        sql("SELECT ts AS time, score AS \"R_t\" FROM risk_updates WHERE sid = '$sid' AND $__timeFilter(ts) "
            "ORDER BY ts", "A", "time_series"),
        sql("SELECT ts AS time, r_eff AS \"R_eff (request)\" FROM decisions WHERE sid = '$sid' AND r_eff IS NOT NULL "
            "AND $__timeFilter(ts) ORDER BY ts", "B", "time_series")], 0, 0, w=24, h=9, ds=PG),
    table("Decisions of the session (why each request was allowed, challenged or refused)",
          "SELECT ts, username, ip, resource, decision, http_status, array_to_string(reasons, ', ') AS reasons, "
          "risk_score AS r_t, r_eff, risk_source, device_status, array_to_string(pip_events, ', ') AS pip_events, "
          "enforced, risk_explanation, total_ms FROM decisions WHERE sid = '$sid' AND $__timeFilter(ts) "
          "ORDER BY ts DESC LIMIT 500", 0, 9, h=11),
    table("Enforcement (Policy Administrator)",
          "SELECT ts, action, source, reason FROM enforcement WHERE sid = '$sid' ORDER BY ts", 0, 20, w=12, h=7),
    table("PIP events of the session",
          "SELECT ts, type, detail FROM pip_events WHERE sid = '$sid' AND $__timeFilter(ts) ORDER BY ts DESC "
          "LIMIT 200", 12, 20, w=12, h=7),
    sessions_table(),
], templating=[sid_var], refresh="10s", time_from="now-3h")

OUT.mkdir(parents=True, exist_ok=True)
for d in (overview, timeline):
    (OUT / f"{d['uid']}.json").write_text(json.dumps(d, indent=1) + "\n", encoding="utf-8")
    print("wrote", OUT / f"{d['uid']}.json")
