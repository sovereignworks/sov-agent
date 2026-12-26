CREATE TABLE IF NOT EXISTS sov_agent.run_workspace_artifacts (
    run_id TEXT PRIMARY KEY REFERENCES sov_agent.runs(id) ON DELETE CASCADE,
    base_sha TEXT,
    changed_files_json TEXT NOT NULL DEFAULT '[]',
    patch TEXT NOT NULL DEFAULT ''
);
