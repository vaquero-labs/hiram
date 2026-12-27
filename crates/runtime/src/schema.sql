CREATE TABLE IF NOT EXISTS identity(
    singleton INTEGER PRIMARY KEY CHECK(singleton=1), authority TEXT NOT NULL, version INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS uploads(
    kind TEXT NOT NULL, hash TEXT NOT NULL, data BLOB NOT NULL,
    staged INTEGER DEFAULT (unixepoch()), PRIMARY KEY(kind,hash)
);
CREATE TABLE IF NOT EXISTS jobs(
    key TEXT PRIMARY KEY, snapshot TEXT NOT NULL CHECK(json_valid(snapshot)),
    id TEXT GENERATED ALWAYS AS (json_extract(snapshot,'$.jobId')) UNIQUE,
    state TEXT GENERATED ALWAYS AS (json_extract(snapshot,'$.state')),
    token TEXT, project TEXT, receipt BLOB, expires INTEGER
);
CREATE INDEX IF NOT EXISTS queue ON jobs(state);
CREATE INDEX IF NOT EXISTS retention ON jobs(expires);
-- Limit each upload retention check to unfinished jobs, including older v1 projects.
CREATE INDEX IF NOT EXISTS pending_jobs ON jobs(project) WHERE receipt IS NULL;
CREATE TABLE IF NOT EXISTS events(
    key TEXT REFERENCES jobs(key), revision INTEGER NOT NULL, prior TEXT NOT NULL, state TEXT NOT NULL,
    reason TEXT NOT NULL, at INTEGER DEFAULT (unixepoch()), PRIMARY KEY(key,revision)
);
CREATE TABLE IF NOT EXISTS job_inputs(
    key TEXT REFERENCES jobs(key), hash TEXT NOT NULL, PRIMARY KEY(key,hash)
);
CREATE TABLE IF NOT EXISTS accounting(
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    unfinished_jobs INTEGER NOT NULL DEFAULT 0,
    retained_bytes INTEGER NOT NULL DEFAULT 0,
    history_bytes INTEGER NOT NULL DEFAULT 0
);
