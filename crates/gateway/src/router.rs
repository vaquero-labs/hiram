//! Durable SQLite reservation store binding `(principal, external_key)` to
//! `(operation, normalized_options, source_descriptors, authority, profile, worker_key, pins, exact_manifest_bytes)`
//! BEFORE worker dispatch (`ROUTE`).
use crate::db::{Db, DbError, Param, Row};
use hiram_wire::{SourceDescriptor, identifier, sha256_hex};
use serde_json::Value;
use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

/// SQLite `PRAGMA application_id` identifying Hiram gateway router DBs (`"HRMG"`).
pub const ROUTER_APPLICATION_ID: i64 = 0x4852_4D47;
/// Current supported Hiram gateway router schema `PRAGMA user_version`.
pub const ROUTER_USER_VERSION: i64 = 1;

const ROUTER_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS router_meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS bindings (
    principal            TEXT NOT NULL,
    external_key         TEXT NOT NULL,
    operation            TEXT NOT NULL,
    normalized_options   TEXT NOT NULL,
    source_descriptors   TEXT NOT NULL,
    request_fingerprint  TEXT NOT NULL,
    profile              TEXT NOT NULL,
    authority            TEXT NOT NULL,
    worker_endpoint      TEXT NOT NULL,
    worker_key           TEXT NOT NULL,
    pins_json            TEXT NOT NULL,
    manifest_sha256      TEXT NOT NULL,
    manifest_bytes       BLOB NOT NULL,
    admission_state      TEXT NOT NULL,
    observed             INTEGER NOT NULL DEFAULT 0,
    last_revision        INTEGER NOT NULL DEFAULT 0,
    last_job_id          TEXT,
    last_receipt_sha256  TEXT,
    last_snapshot_json   TEXT,
    reused_from_key      TEXT,
    created_at           INTEGER NOT NULL,
    updated_at           INTEGER NOT NULL,
    PRIMARY KEY (principal, external_key),
    UNIQUE (authority, worker_key)
);

CREATE TABLE IF NOT EXISTS binding_audit (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    principal    TEXT NOT NULL,
    external_key TEXT NOT NULL,
    event        TEXT NOT NULL,
    detail       TEXT NOT NULL,
    created_at   INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_bindings_external_key ON bindings(external_key);
"#;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RouteError {
    BadKey,
    Conflict(String),
    Forbidden,
    NotFound,
    IntegrityHold(String),
    StaleObservation,
    UnsupportedRouter(String),
    Storage(String),
}

impl From<DbError> for RouteError {
    fn from(e: DbError) -> Self {
        Self::Storage(e.to_string())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Binding {
    pub principal: String,
    pub external_key: String,
    pub operation: String,
    pub normalized_options: String,
    pub source_descriptors: String,
    pub request_fingerprint: String,
    pub profile: String,
    pub authority: String,
    pub worker_endpoint: String,
    pub worker_key: String,
    pub pins_json: String,
    pub manifest_sha256: String,
    pub manifest_bytes: Vec<u8>,
    pub admission_state: String,
    pub observed: bool,
    pub last_revision: u64,
    pub last_job_id: Option<String>,
    pub last_receipt_sha256: Option<String>,
    pub last_snapshot_json: Option<String>,
    pub reused_from_key: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

impl Binding {
    pub fn parsed_options(&self) -> Value {
        serde_json::from_str(&self.normalized_options).unwrap_or(Value::Object(Default::default()))
    }

    pub fn parsed_pins(&self) -> Value {
        serde_json::from_str(&self.pins_json).unwrap_or(Value::Object(Default::default()))
    }

    pub fn parsed_inputs(&self) -> Vec<SourceDescriptor> {
        serde_json::from_str(&self.source_descriptors).unwrap_or_default()
    }
}

#[derive(Clone, Debug)]
pub struct NewReservation {
    pub principal: String,
    pub external_key: String,
    pub operation: String,
    pub normalized_options: String,
    pub source_descriptors: String,
    pub request_fingerprint: String,
    pub profile: String,
    pub authority: String,
    pub worker_endpoint: String,
    pub worker_key: String,
    pub pins_json: String,
    pub manifest_sha256: String,
    pub manifest_bytes: Vec<u8>,
    pub admission_state: String,
    pub observed: bool,
    pub last_revision: u64,
    pub last_job_id: Option<String>,
    pub last_receipt_sha256: Option<String>,
    pub last_snapshot_json: Option<String>,
    pub reused_from_key: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReserveOutcome {
    Reserved(Binding),
    Existing(Binding),
}

/// Compute a collision-resistant opaque worker key scoped to `(principal, external_key)`.
/// Guaranteed to satisfy `hiram_wire::identifier` (`<= 96` chars) and never alias another principal.
pub fn derive_worker_key(principal: &str, external_key: &str) -> String {
    let mut input = Vec::with_capacity(principal.len() + external_key.len() + 16);
    input.extend_from_slice(b"hiram-gw-v1\0");
    input.extend_from_slice(principal.as_bytes());
    input.push(0);
    input.extend_from_slice(external_key.as_bytes());
    let digest = sha256_hex(&input);
    format!("gw-{}", &digest[..40])
}

/// Canonical fingerprint binding operation, normalized options, source descriptors, and optional
/// client-supplied pins. Guarantees that `file.volume` and `file.surface_area` on identical STEP
/// bytes always have distinct fingerprints.
pub fn compute_request_fingerprint(
    operation: &str,
    normalized_options: &str,
    source_descriptors: &str,
    client_pins_json: Option<&str>,
) -> String {
    let mut data = Vec::new();
    data.extend_from_slice(b"hiram-req-v1\0");
    data.extend_from_slice(operation.as_bytes());
    data.push(0);
    data.extend_from_slice(normalized_options.as_bytes());
    data.push(0);
    data.extend_from_slice(source_descriptors.as_bytes());
    data.push(0);
    if let Some(pins) = client_pins_json {
        data.extend_from_slice(pins.as_bytes());
    }
    sha256_hex(&data)
}

/// Canonical JSON serialization with sorted keys at every object depth.
pub fn canonical_json(value: &Value) -> String {
    serde_json::to_string(&sort_value(value)).expect("canonical json")
}

fn sort_value(v: &Value) -> Value {
    match v {
        Value::Object(map) => {
            let mut sorted = serde_json::Map::new();
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            for k in keys {
                sorted.insert(k.clone(), sort_value(&map[k]));
            }
            Value::Object(sorted)
        }
        Value::Array(items) => Value::Array(items.iter().map(sort_value).collect()),
        other => other.clone(),
    }
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn row_to_binding(row: &Row) -> Result<Binding, RouteError> {
    Ok(Binding {
        principal: row.text(0)?.to_string(),
        external_key: row.text(1)?.to_string(),
        operation: row.text(2)?.to_string(),
        normalized_options: row.text(3)?.to_string(),
        source_descriptors: row.text(4)?.to_string(),
        request_fingerprint: row.text(5)?.to_string(),
        profile: row.text(6)?.to_string(),
        authority: row.text(7)?.to_string(),
        worker_endpoint: row.text(8)?.to_string(),
        worker_key: row.text(9)?.to_string(),
        pins_json: row.text(10)?.to_string(),
        manifest_sha256: row.text(11)?.to_string(),
        manifest_bytes: row.blob(12)?.to_vec(),
        admission_state: row.text(13)?.to_string(),
        observed: row.int(14)? != 0,
        last_revision: row.int(15)?.max(0) as u64,
        last_job_id: row.opt_text(16)?.map(ToOwned::to_owned),
        last_receipt_sha256: row.opt_text(17)?.map(ToOwned::to_owned),
        last_snapshot_json: row.opt_text(18)?.map(ToOwned::to_owned),
        reused_from_key: row.opt_text(19)?.map(ToOwned::to_owned),
        created_at: row.int(20)?,
        updated_at: row.int(21)?,
    })
}

const SELECT_BINDING: &str = "SELECT principal, external_key, operation, normalized_options, \
    source_descriptors, request_fingerprint, profile, authority, worker_endpoint, worker_key, \
    pins_json, manifest_sha256, manifest_bytes, admission_state, observed, last_revision, \
    last_job_id, last_receipt_sha256, last_snapshot_json, reused_from_key, created_at, updated_at \
    FROM bindings WHERE principal=? AND external_key=?";

pub struct RouteStore {
    db: Mutex<Db>,
}

impl RouteStore {
    /// Fail-closed `SQLITE_OPEN_READONLY` pre-check before touching WAL/SHM.
    /// Rejects foreign `application_id` or future `user_version > ROUTER_USER_VERSION`
    /// without mutating a single byte of the database or creating `-wal`/`-shm` sidecars.
    fn precheck_readonly(path: &Path) -> Result<(), RouteError> {
        let Ok(meta) = std::fs::symlink_metadata(path) else {
            return Ok(());
        };
        if !meta.is_file() || meta.len() == 0 {
            return Ok(());
        }
        let ro = Db::open_readonly(path)?;
        let app_id = ro.one("PRAGMA application_id", &[])?.int(0)?;
        let user_ver = ro.one("PRAGMA user_version", &[])?.int(0)?;
        if app_id != 0 && app_id != ROUTER_APPLICATION_ID {
            return Err(RouteError::UnsupportedRouter(format!(
                "unsupported_router: foreign SQLite application_id 0x{app_id:08x} (expected 0x{ROUTER_APPLICATION_ID:08x})"
            )));
        }
        if user_ver > ROUTER_USER_VERSION {
            return Err(RouteError::UnsupportedRouter(format!(
                "unsupported_router: router user_version {user_ver} exceeds supported version {ROUTER_USER_VERSION}"
            )));
        }
        Ok(())
    }

    pub fn open(path: &Path) -> Result<Self, RouteError> {
        if let Some(parent) = path.parent() {
            use std::os::unix::fs::DirBuilderExt;
            if !parent.exists() {
                std::fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(parent)
                    .map_err(|e| RouteError::Storage(e.to_string()))?;
            }
        }
        Self::precheck_readonly(path)?;
        let db = Db::open(path)?;
        db.exec_batch(ROUTER_SCHEMA)?;
        db.run(&format!("PRAGMA application_id = {ROUTER_APPLICATION_ID}"), &[])?;
        db.run(&format!("PRAGMA user_version = {ROUTER_USER_VERSION}"), &[])?;
        db.transaction_immediate(|conn| {
            conn.run(
                "INSERT INTO router_meta(key, value) VALUES('application_id', 'HRMG') \
                 ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                &[],
            )?;
            conn.run(
                "INSERT INTO router_meta(key, value) VALUES('schema_version', ?) \
                 ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                &[Param::Text(&ROUTER_USER_VERSION.to_string())],
            )?;
            Ok(())
        })?;
        Ok(Self { db: Mutex::new(db) })
    }

    /// Look up an existing binding strictly scoped to `principal`.
    /// Returns `RouteError::Forbidden` if another principal owns `external_key`.
    pub fn get_for_principal(
        &self,
        principal: &str,
        external_key: &str,
    ) -> Result<Binding, RouteError> {
        if !identifier(external_key) {
            return Err(RouteError::BadKey);
        }
        let db = self.db.lock().unwrap();
        if let Some(row) = db.opt_one(
            SELECT_BINDING,
            &[Param::Text(principal), Param::Text(external_key)],
        )? {
            return row_to_binding(&row);
        }
        let foreign = db.opt_one(
            "SELECT 1 FROM bindings WHERE external_key=? AND principal!=? LIMIT 1",
            &[Param::Text(external_key), Param::Text(principal)],
        )?;
        if foreign.is_some() {
            return Err(RouteError::Forbidden);
        }
        Err(RouteError::NotFound)
    }

    /// Check if `principal` already holds a binding for `external_key` (never triggers cross-principal error
    /// because two principals may independently allocate the same external key).
    pub fn find_owned(
        &self,
        principal: &str,
        external_key: &str,
    ) -> Result<Option<Binding>, RouteError> {
        if !identifier(external_key) {
            return Err(RouteError::BadKey);
        }
        let db = self.db.lock().unwrap();
        match db.opt_one(
            SELECT_BINDING,
            &[Param::Text(principal), Param::Text(external_key)],
        )? {
            Some(row) => Ok(Some(row_to_binding(&row)?)),
            None => Ok(None),
        }
    }

    /// Atomic `BEGIN IMMEDIATE` reservation BEFORE worker dispatch.
    ///
    /// - If `(principal, external_key)` does not exist, inserts and commits the immutable binding.
    /// - If it already exists and `(operation, normalized_options, source_descriptors, request_fingerprint)` match,
    ///   returns `ReserveOutcome::Existing(existing)` preserving the ORIGINAL authority, worker_endpoint,
    ///   worker_key, pins, and exact manifest bytes.
    /// - If it already exists with ANY difference (e.g., `file.volume` vs `file.surface_area` on identical
    ///   STEP bytes, or changed target format/options/inputs/client pins), returns `RouteError::Conflict`.
    pub fn reserve_or_get(&self, req: &NewReservation) -> Result<ReserveOutcome, RouteError> {
        if !identifier(&req.external_key) || !identifier(&req.worker_key) {
            return Err(RouteError::BadKey);
        }
        let db = self.db.lock().unwrap();
        enum TxOutcome {
            Reserved(Binding),
            Existing(Binding),
            Conflict(String),
        }
        let tx = db.transaction_immediate(|conn| {
            if let Some(row) = conn.opt_one(
                SELECT_BINDING,
                &[Param::Text(&req.principal), Param::Text(&req.external_key)],
            )? {
                let existing = row_to_binding(&row).map_err(|_| DbError::Corrupt)?;
                if existing.operation == req.operation
                    && existing.normalized_options == req.normalized_options
                    && existing.source_descriptors == req.source_descriptors
                    && existing.request_fingerprint == req.request_fingerprint
                {
                    return Ok(TxOutcome::Existing(existing));
                }
                let reason = if existing.operation != req.operation {
                    format!(
                        "key `{}` is already bound to operation `{}` (requested `{}`)",
                        req.external_key, existing.operation, req.operation
                    )
                } else if existing.normalized_options != req.normalized_options {
                    format!(
                        "key `{}` is already bound with different normalized options",
                        req.external_key
                    )
                } else if existing.source_descriptors != req.source_descriptors {
                    format!(
                        "key `{}` is already bound to different input descriptors",
                        req.external_key
                    )
                } else {
                    format!(
                        "key `{}` is already bound with different request parameters",
                        req.external_key
                    )
                };
                return Ok(TxOutcome::Conflict(reason));
            }

            let now = now_unix();
            fn opt_param(o: &Option<String>) -> Param<'_> {
                match o {
                    Some(s) => Param::Text(s.as_str()),
                    None => Param::Null,
                }
            }
            conn.run(
                "INSERT INTO bindings(\
                    principal, external_key, operation, normalized_options, source_descriptors, \
                    request_fingerprint, profile, authority, worker_endpoint, worker_key, \
                    pins_json, manifest_sha256, manifest_bytes, admission_state, observed, \
                    last_revision, last_job_id, last_receipt_sha256, last_snapshot_json, \
                    reused_from_key, created_at, updated_at\
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                &[
                    Param::Text(&req.principal),
                    Param::Text(&req.external_key),
                    Param::Text(&req.operation),
                    Param::Text(&req.normalized_options),
                    Param::Text(&req.source_descriptors),
                    Param::Text(&req.request_fingerprint),
                    Param::Text(&req.profile),
                    Param::Text(&req.authority),
                    Param::Text(&req.worker_endpoint),
                    Param::Text(&req.worker_key),
                    Param::Text(&req.pins_json),
                    Param::Text(&req.manifest_sha256),
                    Param::Blob(&req.manifest_bytes),
                    Param::Text(&req.admission_state),
                    Param::Int(i64::from(req.observed)),
                    Param::Int(req.last_revision as i64),
                    opt_param(&req.last_job_id),
                    opt_param(&req.last_receipt_sha256),
                    opt_param(&req.last_snapshot_json),
                    opt_param(&req.reused_from_key),
                    Param::Int(now),
                    Param::Int(now),
                ],
            )?;
            conn.run(
                "INSERT INTO binding_audit(principal, external_key, event, detail, created_at) \
                 VALUES(?,?,?,?,?)",
                &[
                    Param::Text(&req.principal),
                    Param::Text(&req.external_key),
                    Param::Text("reserved"),
                    Param::Text(&req.operation),
                    Param::Int(now),
                ],
            )?;
            let row = conn.one(
                SELECT_BINDING,
                &[Param::Text(&req.principal), Param::Text(&req.external_key)],
            )?;
            let inserted = row_to_binding(&row).map_err(|_| DbError::Corrupt)?;
            Ok(TxOutcome::Reserved(inserted))
        })?;
        match tx {
            TxOutcome::Reserved(b) => Ok(ReserveOutcome::Reserved(b)),
            TxOutcome::Existing(b) => Ok(ReserveOutcome::Existing(b)),
            TxOutcome::Conflict(msg) => Err(RouteError::Conflict(msg)),
        }
    }

    // The caller's binding can be stale after the round trip to the worker. Re-read
    // the observation under the write lock, including across gateway processes.
    pub fn record_observation(
        &self,
        binding: &Binding,
        snapshot: &Value,
    ) -> Result<(), RouteError> {
        let revision = snapshot["revision"]
            .as_i64()
            .filter(|r| *r > 0)
            .ok_or_else(|| RouteError::IntegrityHold("invalid worker revision".into()))?;
        let job = snapshot["jobId"]
            .as_str()
            .filter(|s| identifier(s))
            .ok_or_else(|| RouteError::IntegrityHold("invalid worker job ID".into()))?;
        let receipt = snapshot["receiptSha256"].as_str();
        let state = if snapshot["state"] == "cancelled" {
            "cancelled"
        } else {
            "admitted"
        };
        let raw = snapshot.to_string();
        let principal = &binding.principal;
        let key = &binding.external_key;
        let db = self.db.lock().unwrap();
        db.transaction_immediate(|conn| {
            let row = conn.one(
                "SELECT admission_state,last_revision,last_job_id,last_receipt_sha256,last_snapshot_json
                 FROM bindings WHERE principal=? AND external_key=?",
                &[Param::Text(principal), Param::Text(key)],
            )?;
            if row.text(0)? == "integrity_hold" {
                return Ok(Err(RouteError::IntegrityHold("operation is held".into())));
            }
            let last = row.int(1)?;
            if revision < last {
                // A delayed poll is allowed. Never return it as the current head.
                return Ok(Err(RouteError::StaleObservation));
            }
            let prior = row.opt_text(4)?;
            if row.opt_text(2)?.is_some_and(|v| v != job)
                || row.opt_text(3)?.is_some_and(|v| Some(v) != receipt)
                || (revision == last && prior.is_some_and(|v| v != raw))
            {
                let reason = "worker changed a recorded job, receipt or revision";
                Self::hold(conn, principal, key, reason)?;
                return Ok(Err(RouteError::IntegrityHold(reason.into())));
            }
            // A poll of an unchanged revision must not dirty the WAL.
            if revision != last || prior.is_none() {
                conn.run(
                    "UPDATE bindings SET admission_state=?, observed=1, last_revision=?,
                     last_job_id=?, last_receipt_sha256=?, last_snapshot_json=?, updated_at=?
                     WHERE principal=? AND external_key=?",
                    &[
                        Param::Text(state), Param::Int(revision), Param::Text(job),
                        receipt.map_or(Param::Null, Param::Text), Param::Text(&raw),
                        Param::Int(now_unix()), Param::Text(principal), Param::Text(key),
                    ],
                )?;
            }
            Ok(Ok(()))
        })?
    }

    pub fn mark_integrity_hold(
        &self,
        principal: &str,
        external_key: &str,
        reason: &str,
    ) -> Result<(), RouteError> {
        let db = self.db.lock().unwrap();
        db.transaction_immediate(|conn| Self::hold(conn, principal, external_key, reason))?;
        Ok(())
    }

    fn hold(conn: &Db, principal: &str, external_key: &str, reason: &str) -> Result<(), DbError> {
        let now = now_unix();
        conn.run(
            "UPDATE bindings SET admission_state='integrity_hold', updated_at=?
             WHERE principal=? AND external_key=?",
            &[
                Param::Int(now),
                Param::Text(principal),
                Param::Text(external_key),
            ],
        )?;
        conn.run(
            "INSERT INTO binding_audit(principal, external_key, event, detail, created_at)
             VALUES(?,?,?,?,?)",
            &[
                Param::Text(principal),
                Param::Text(external_key),
                Param::Text("integrity_hold"),
                Param::Text(reason),
                Param::Int(now),
            ],
        )?;
        Ok(())
    }
}
