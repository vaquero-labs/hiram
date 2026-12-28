CREATE TABLE IF NOT EXISTS identity(
    singleton INTEGER PRIMARY KEY CHECK(singleton=1), authority TEXT NOT NULL, version INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS cas_objects(
    sha256 TEXT PRIMARY KEY,
    bytes INTEGER NOT NULL CHECK(bytes > 0),
    refcount INTEGER NOT NULL DEFAULT 0 CHECK(refcount >= 0),
    created_at INTEGER NOT NULL DEFAULT (unixepoch())
);
CREATE TABLE IF NOT EXISTS cas_leases(
    lease_id TEXT PRIMARY KEY,
    sha256 TEXT NOT NULL REFERENCES cas_objects(sha256),
    pid INTEGER NOT NULL,
    acquired_at INTEGER NOT NULL DEFAULT (unixepoch()),
    expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS cas_leases_sha ON cas_leases(sha256);
CREATE INDEX IF NOT EXISTS cas_leases_expires ON cas_leases(expires_at);
CREATE TABLE IF NOT EXISTS uploads(
    kind TEXT NOT NULL,
    hash TEXT NOT NULL,
    data BLOB NOT NULL,
    staged INTEGER DEFAULT (unixepoch()),
    storage TEXT NOT NULL DEFAULT 'inline' CHECK(storage IN ('inline','cas')),
    cas_sha256 TEXT REFERENCES cas_objects(sha256),
    bytes INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY(kind,hash),
    CHECK((storage = 'inline' AND cas_sha256 IS NULL) OR (storage = 'cas' AND cas_sha256 IS NOT NULL AND bytes > 0))
);
CREATE TABLE IF NOT EXISTS upload_usage(
    kind TEXT NOT NULL,
    hash TEXT NOT NULL,
    used_at INTEGER NOT NULL,
    seq INTEGER NOT NULL,
    PRIMARY KEY(kind,hash),
    FOREIGN KEY(kind,hash) REFERENCES uploads(kind,hash) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS upload_usage_lru ON upload_usage(used_at ASC, seq ASC, kind ASC, hash ASC);
CREATE TABLE IF NOT EXISTS jobs(
    key TEXT PRIMARY KEY, snapshot TEXT NOT NULL CHECK(json_valid(snapshot)),
    id TEXT GENERATED ALWAYS AS (json_extract(snapshot,'$.jobId')) UNIQUE,
    state TEXT GENERATED ALWAYS AS (json_extract(snapshot,'$.state')),
    token TEXT, project TEXT, receipt BLOB, expires INTEGER
);
CREATE INDEX IF NOT EXISTS queue ON jobs(state) WHERE state = 'queued';
CREATE INDEX IF NOT EXISTS retention ON jobs(expires) WHERE expires IS NOT NULL;
-- Limit each upload retention check to unfinished jobs, including older v1 projects.
CREATE INDEX IF NOT EXISTS pending_jobs ON jobs(project) WHERE receipt IS NULL;
CREATE TABLE IF NOT EXISTS events(
    key TEXT REFERENCES jobs(key), revision INTEGER NOT NULL, prior TEXT NOT NULL, state TEXT NOT NULL,
    reason TEXT NOT NULL, at INTEGER DEFAULT (unixepoch()), PRIMARY KEY(key,revision)
);
CREATE TABLE IF NOT EXISTS job_inputs(
    key TEXT REFERENCES jobs(key), hash TEXT NOT NULL, PRIMARY KEY(key,hash)
);
CREATE INDEX IF NOT EXISTS job_inputs_hash ON job_inputs(hash);
CREATE TABLE IF NOT EXISTS cas_artifacts(
    key TEXT NOT NULL REFERENCES jobs(key),
    role TEXT NOT NULL,
    sha256 TEXT NOT NULL REFERENCES cas_objects(sha256),
    bytes INTEGER NOT NULL CHECK(bytes > 0),
    PRIMARY KEY(key, role)
);
CREATE INDEX IF NOT EXISTS cas_artifacts_sha ON cas_artifacts(sha256);
CREATE TABLE IF NOT EXISTS accounting(
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    unfinished_jobs INTEGER NOT NULL DEFAULT 0,
    retained_bytes INTEGER NOT NULL DEFAULT 0,
    history_bytes INTEGER NOT NULL DEFAULT 0,
    staging_bytes INTEGER NOT NULL DEFAULT 0,
    usage_seq INTEGER NOT NULL DEFAULT 0
);
-- Atomic refcount conservation triggers: never use INSERT OR REPLACE on uploads or cas_artifacts.
CREATE TRIGGER IF NOT EXISTS cas_uploads_ref_inc
AFTER INSERT ON uploads
WHEN NEW.storage = 'cas' AND NEW.cas_sha256 IS NOT NULL
BEGIN
    UPDATE cas_objects SET refcount = refcount + 1 WHERE sha256 = NEW.cas_sha256;
END;
CREATE TRIGGER IF NOT EXISTS cas_uploads_ref_dec
AFTER DELETE ON uploads
WHEN OLD.storage = 'cas' AND OLD.cas_sha256 IS NOT NULL
BEGIN
    UPDATE cas_objects SET refcount = refcount - 1 WHERE sha256 = OLD.cas_sha256;
END;
CREATE TRIGGER IF NOT EXISTS cas_uploads_ref_immutable
BEFORE UPDATE OF storage, cas_sha256 ON uploads
WHEN OLD.storage != NEW.storage OR coalesce(OLD.cas_sha256, '') != coalesce(NEW.cas_sha256, '')
BEGIN
    SELECT RAISE(ABORT, 'immutable_cas_ref');
END;
CREATE TRIGGER IF NOT EXISTS cas_artifacts_ref_inc
AFTER INSERT ON cas_artifacts
BEGIN
    UPDATE cas_objects SET refcount = refcount + 1 WHERE sha256 = NEW.sha256;
END;
CREATE TRIGGER IF NOT EXISTS cas_artifacts_ref_dec
AFTER DELETE ON cas_artifacts
BEGIN
    UPDATE cas_objects SET refcount = refcount - 1 WHERE sha256 = OLD.sha256;
END;
CREATE TRIGGER IF NOT EXISTS cas_artifacts_ref_immutable
BEFORE UPDATE OF sha256 ON cas_artifacts
WHEN OLD.sha256 != NEW.sha256
BEGIN
    SELECT RAISE(ABORT, 'immutable_cas_ref');
END;
