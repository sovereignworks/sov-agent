-- PostgreSQL 17 DDL for sov_agent
CREATE SCHEMA IF NOT EXISTS sov_agent;

CREATE TABLE IF NOT EXISTS sov_agent.runs (
    id TEXT PRIMARY KEY,
    caller TEXT NOT NULL,
    idempotency_key TEXT,
    request_hash TEXT NOT NULL,
    lane_key TEXT NOT NULL,
    state TEXT NOT NULL,
    attempt_id TEXT NOT NULL,
    lease_until DOUBLE PRECISION NOT NULL,
    child_pid INTEGER,
    child_pgid INTEGER,
    child_start_ticks TEXT,
    cost_micros BIGINT NOT NULL DEFAULT 0,
    cost_reserved_micros BIGINT NOT NULL DEFAULT 0,
    cost_actual_micros BIGINT NOT NULL DEFAULT 0,
    answer TEXT NOT NULL DEFAULT '',
    error TEXT NOT NULL DEFAULT '',
    session_id TEXT,
    failure_kind TEXT,
    privacy_tier TEXT NOT NULL DEFAULT 'standard',
    created_at DOUBLE PRECISION NOT NULL,
    updated_at DOUBLE PRECISION NOT NULL,
    UNIQUE(caller, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_runs_lane_state ON sov_agent.runs (lane_key, state);

CREATE TABLE IF NOT EXISTS sov_agent.sessions (
    session_id TEXT PRIMARY KEY,
    caller TEXT NOT NULL,
    lane_key TEXT NOT NULL,
    privacy_tier TEXT NOT NULL DEFAULT 'standard',
    created_at DOUBLE PRECISION NOT NULL,
    last_used_at DOUBLE PRECISION NOT NULL
);

CREATE TABLE IF NOT EXISTS sov_agent.lane_holds (
    lane_key TEXT PRIMARY KEY,
    reason TEXT,
    held_until DOUBLE PRECISION,
    created_at DOUBLE PRECISION
);

CREATE TABLE IF NOT EXISTS sov_agent.budget (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    cap_micros BIGINT NOT NULL,
    spent_micros BIGINT NOT NULL DEFAULT 0,
    reserved_micros BIGINT NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS sov_agent.quota_windows (
    service TEXT NOT NULL,
    "window" TEXT NOT NULL,
    used DOUBLE PRECISION,
    quota_limit DOUBLE PRECISION NOT NULL,
    resets_at DOUBLE PRECISION,
    observed_at DOUBLE PRECISION NOT NULL DEFAULT 0,
    confidence TEXT NOT NULL DEFAULT 'observed',
    PRIMARY KEY (service, "window")
);

CREATE TABLE IF NOT EXISTS sov_agent.service_backoffs (
    service TEXT PRIMARY KEY,
    backoff_until DOUBLE PRECISION NOT NULL,
    updated_at DOUBLE PRECISION NOT NULL
);
