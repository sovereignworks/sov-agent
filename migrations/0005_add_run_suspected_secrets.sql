CREATE TABLE IF NOT EXISTS sov_agent.run_suspected_secrets (
    run_id TEXT PRIMARY KEY REFERENCES sov_agent.runs(id) ON DELETE CASCADE,
    findings_json TEXT NOT NULL DEFAULT '[]'
);
