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
CREATE TABLE IF NOT EXISTS events(
    key TEXT REFERENCES jobs(key), revision INTEGER NOT NULL, prior TEXT NOT NULL, state TEXT NOT NULL,
    reason TEXT NOT NULL, at INTEGER DEFAULT (unixepoch()), PRIMARY KEY(key,revision)
);
CREATE TABLE IF NOT EXISTS outputs(
    key TEXT PRIMARY KEY REFERENCES jobs(key), package BLOB NOT NULL, report BLOB NOT NULL
);
