-- TrustWatch audit store (database "trustwatch"). Idempotent: run at every collector start.
-- One row per PEP decision, risk evaluation, enforcement action and PIP event, so every
-- decision can be explained afterwards (signals -> risk -> policy rule -> enforcement).

CREATE TABLE IF NOT EXISTS decisions (
    id              bigserial PRIMARY KEY,
    ts              timestamptz NOT NULL,
    request_id      text,
    sid             text,
    username        text,
    mode            text,
    strategy        text,
    ip              inet,
    method          text,
    path            text,
    resource        text,
    sensitivity     smallint,
    decision        text NOT NULL,
    http_status     smallint,
    reasons         text[],
    risk_score      real,
    r_eff           real,
    risk_source     text,
    risk_trigger    text,
    risk_override   text,
    risk_explanation text,
    device_claimed  text,
    device          text,
    device_status   text,
    pip_events      text[],
    session_action  text,
    enforced        text,
    total_ms        real,
    opa_ms          real,
    risk_ms         real,
    raw             jsonb
);
CREATE INDEX IF NOT EXISTS decisions_sid_ts ON decisions (sid, ts);
CREATE INDEX IF NOT EXISTS decisions_ts ON decisions (ts);
CREATE INDEX IF NOT EXISTS decisions_decision ON decisions (decision, ts);

CREATE TABLE IF NOT EXISTS risk_updates (
    id        bigserial PRIMARY KEY,
    ts        timestamptz NOT NULL,
    sid       text NOT NULL,
    score     real NOT NULL,
    prev      real,
    override  text,
    trigger   text,
    stream_id text UNIQUE
);
CREATE INDEX IF NOT EXISTS risk_updates_sid_ts ON risk_updates (sid, ts);

CREATE TABLE IF NOT EXISTS enforcement (
    id        bigserial PRIMARY KEY,
    ts        timestamptz NOT NULL,
    sid       text NOT NULL,
    action    text NOT NULL,
    reason    text,
    source    text,
    detail    jsonb,
    stream_id text UNIQUE
);
CREATE INDEX IF NOT EXISTS enforcement_sid_ts ON enforcement (sid, ts);

CREATE TABLE IF NOT EXISTS pip_events (
    id        bigserial PRIMARY KEY,
    ts        timestamptz NOT NULL,
    type      text NOT NULL,
    sid       text,
    detail    jsonb,
    stream_id text UNIQUE
);
CREATE INDEX IF NOT EXISTS pip_events_sid_ts ON pip_events (sid, ts);

CREATE TABLE IF NOT EXISTS pep_access (
    id           bigserial PRIMARY KEY,
    ts           timestamptz NOT NULL,
    request_id   text,
    ip           inet,
    method       text,
    uri          text,
    status       smallint,
    decision     text,
    reasons      text,
    user_agent   text,
    device_id    text,
    request_time real,
    authz_time   real
);
CREATE INDEX IF NOT EXISTS pep_access_ts ON pep_access (ts);
CREATE INDEX IF NOT EXISTS pep_access_request_id ON pep_access (request_id);

-- read positions, committed in the same transaction as the rows they produced
CREATE TABLE IF NOT EXISTS collector_state (
    source   text PRIMARY KEY,
    position text NOT NULL
);

-- convenience view for the Grafana session timeline and the thesis tables
CREATE OR REPLACE VIEW session_timeline AS
    SELECT ts, sid, 'decision' AS kind, decision AS what, resource AS detail, risk_score AS score,
           array_to_string(reasons, ',') AS reasons
      FROM decisions WHERE sid IS NOT NULL
    UNION ALL
    SELECT ts, sid, 'risk', trigger, override, score, NULL FROM risk_updates
    UNION ALL
    SELECT ts, sid, 'enforcement', action, source, NULL, reason FROM enforcement
    UNION ALL
    SELECT ts, sid, 'pip', type, detail::text, NULL, NULL FROM pip_events WHERE sid IS NOT NULL;
