//! Worker IPC transport speaking Hiram's frozen v1 Unix socket wire protocol,
//! plus a deterministic in-process mock worker for fault injection and race testing.
use hiram_wire::{Reply, Wire, read_header, sha256_hex, write_frame};
use serde_json::{Value, json};
use std::io::Read;
use std::net::Shutdown;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WorkerError {
    Unavailable(String),
    Unauthorized,
    BadFrame,
    DigestMismatch,
    Remote { code: String, retryable: bool },
}

impl std::fmt::Display for WorkerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unavailable(msg) => write!(f, "unavailable: {msg}"),
            Self::Unauthorized => f.write_str("unauthorized peer socket"),
            Self::BadFrame => f.write_str("bad_frame"),
            Self::DigestMismatch => f.write_str("digest_mismatch"),
            Self::Remote { code, .. } => f.write_str(code),
        }
    }
}

pub trait WorkerTransport: Send + Sync {
    fn capabilities(&self, endpoint: &str, wire: Wire) -> Result<Value, WorkerError>;
    fn call(
        &self,
        endpoint: &str,
        wire: Wire,
        authority: &str,
        op: &str,
        body: Value,
        data: Vec<u8>,
    ) -> Result<(Value, Vec<u8>), WorkerError>;
}

static REQ_COUNTER: AtomicU64 = AtomicU64::new(1);

fn next_req_id() -> String {
    let n = REQ_COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("gw-{}-{n}", std::process::id())
}

fn same_user(stream: &UnixStream) -> bool {
    #[cfg(target_os = "macos")]
    {
        let (mut user, mut group) = (0, 0);
        // SAFETY: getpeereid writes to live integer outputs for a valid socket fd.
        let rc = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut user, &mut group) };
        // SAFETY: geteuid has no side effects.
        let euid = unsafe { libc::geteuid() };
        rc == 0 && user == euid
    }
    #[cfg(target_os = "linux")]
    {
        let mut info = libc::ucred { pid: 0, uid: 0, gid: 0 };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: getsockopt fills ucred with its actual size.
        let rc = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut info as *mut libc::ucred).cast(),
                &mut len,
            )
        };
        // SAFETY: geteuid has no side effects.
        let euid = unsafe { libc::geteuid() };
        rc == 0 && len as usize == std::mem::size_of::<libc::ucred>() && info.uid == euid
    }
}

/// Real production Hiram v1 Unix socket client.
pub struct UnixWorkerTransport {
    timeout: Duration,
}

impl Default for UnixWorkerTransport {
    fn default() -> Self {
        Self { timeout: Duration::from_secs(30) }
    }
}

impl UnixWorkerTransport {
    pub fn new(timeout: Duration) -> Self {
        Self { timeout }
    }

    fn exchange(
        &self,
        endpoint: &str,
        wire: Wire,
        authority: Option<&str>,
        op: &str,
        body: Value,
        data: Vec<u8>,
    ) -> Result<(Value, Vec<u8>), WorkerError> {
        let mut stream = UnixStream::connect(endpoint)
            .map_err(|e| WorkerError::Unavailable(format!("{endpoint}: {e}")))?;
        if !same_user(&stream) {
            return Err(WorkerError::Unauthorized);
        }
        Self::exchange_frame(&mut stream, wire, authority, op, body, data, self.timeout, true)
    }

    /// A socket request ends at EOF. The private stdio channel instead uses
    /// the same length-delimited messages repeatedly until the CLI exits.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn exchange_frame(
        mut stream: &mut UnixStream, wire: Wire, authority: Option<&str>, op: &str,
        body: Value, data: Vec<u8>, timeout: Duration, one_shot: bool,
    ) -> Result<(Value, Vec<u8>), WorkerError> {
        let id = next_req_id();
        let req = json!({"v":1,"id":id,"authority":authority,"op":op,"body":body});
        stream
            .set_read_timeout(Some(timeout))
            .and_then(|_| stream.set_write_timeout(Some(timeout)))
            .and_then(|_| write_frame(&mut stream, Reply(req, data)))
            .map_err(|e| WorkerError::Unavailable(e.to_string()))?;
        if one_shot {
            stream.shutdown(Shutdown::Write).map_err(|e| WorkerError::Unavailable(e.to_string()))?;
        }

        let header = read_header(&mut stream).map_err(|_| WorkerError::BadFrame)?;
        let resp: Value = serde_json::from_slice(&header).map_err(|_| WorkerError::BadFrame)?;
        if resp["v"] != 1 || resp["id"] != id {
            return Err(WorkerError::BadFrame);
        }
        if resp["ok"] != true {
            let code = resp["error"]["code"].as_str().unwrap_or("unavailable").to_string();
            let retryable = resp["error"]["retryable"].as_bool().unwrap_or(false);
            return Err(WorkerError::Remote { code, retryable });
        }

        let mut payload = Vec::new();
        if op == "get" {
            let desc = &resp["body"];
            let count = desc["bytes"].as_u64().ok_or(WorkerError::BadFrame)?;
            let max_len = if body["role"] == "receipt" {
                hiram_wire::MAX_HEADER as u64
            } else {
                wire.output as u64
            };
            if count == 0
                || count > max_len
                || desc["role"] != body["role"]
                || (body["role"] == "receipt" && desc["sha256"] != body["receiptSha256"])
            {
                return Err(WorkerError::BadFrame);
            }
            payload.resize(count as usize, 0);
            stream
                .read_exact(&mut payload)
                .map_err(|e| WorkerError::Unavailable(e.to_string()))?;
            if Some(sha256_hex(&payload).as_str()) != desc["sha256"].as_str() {
                return Err(WorkerError::DigestMismatch);
            }
        }
        if one_shot && !matches!(stream.read(&mut [0u8; 1]), Ok(0)) {
            return Err(WorkerError::BadFrame);
        }
        Ok((resp["body"].clone(), payload))
    }
}

impl WorkerTransport for UnixWorkerTransport {
    fn capabilities(&self, endpoint: &str, wire: Wire) -> Result<Value, WorkerError> {
        self.exchange(endpoint, wire, None, "capabilities", json!({}), Vec::new())
            .map(|(body, _)| body)
    }

    fn call(
        &self,
        endpoint: &str,
        wire: Wire,
        authority: &str,
        op: &str,
        body: Value,
        data: Vec<u8>,
    ) -> Result<(Value, Vec<u8>), WorkerError> {
        self.exchange(endpoint, wire, Some(authority), op, body, data)
    }
}

/// Deterministic in-process worker transport for testing ROUTE, HTTP, CONVERT, SSE, and fault injection.
pub mod mock {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    #[derive(Clone)]
    pub struct MockJob {
        pub key: String,
        pub job_id: String,
        pub manifest_sha256: String,
        pub state: String,
        pub code: String,
        pub execution: u32,
        pub revision: u64,
        pub availability: String,
        pub receipt_bytes: Vec<u8>,
        pub receipt_sha256: String,
        pub artifacts: BTreeMap<String, Vec<u8>>,
    }

    pub struct MockWorkerState {
        pub authority: String,
        pub job_kind: String,
        pub ready: bool,
        pub pins: Value,
        pub uploads: BTreeMap<(String, String), Vec<u8>>,
        pub jobs: BTreeMap<String, MockJob>,
        pub submit_count: usize,
        pub drop_next_submit_reply: bool,
        pub drop_next_ack_reply: bool,
        pub artifact_factory:
            Arc<dyn Fn(&str, &[u8], &BTreeMap<(String, String), Vec<u8>>) -> BTreeMap<String, Vec<u8>> + Send + Sync>,
    }

    impl MockWorkerState {
        pub fn new(
            authority: impl Into<String>,
            job_kind: impl Into<String>,
            pins: Value,
            artifact_factory: impl Fn(&str, &[u8], &BTreeMap<(String, String), Vec<u8>>) -> BTreeMap<String, Vec<u8>>
                + Send
                + Sync
                + 'static,
        ) -> Self {
            Self {
                authority: authority.into(),
                job_kind: job_kind.into(),
                ready: true,
                pins,
                uploads: BTreeMap::new(),
                jobs: BTreeMap::new(),
                submit_count: 0,
                drop_next_submit_reply: false,
                drop_next_ack_reply: false,
                artifact_factory: Arc::new(artifact_factory),
            }
        }

        fn snapshot_for(authority: &str, job: &MockJob) -> Value {
            let mut obj = json!({
                "authority": authority,
                "key": job.key,
                "jobId": job.job_id,
                "manifestSha256": job.manifest_sha256,
                "state": job.state,
                "revision": job.revision,
                "execution": job.execution,
                "code": job.code,
                "availability": job.availability
            });
            if !job.receipt_sha256.is_empty() {
                obj["receiptSha256"] = json!(job.receipt_sha256);
            }
            obj
        }

        fn snapshot(&self, job: &MockJob) -> Value {
            Self::snapshot_for(&self.authority, job)
        }
    }

    #[derive(Default)]
    pub struct MockTransport {
        pub endpoints: Mutex<BTreeMap<String, Arc<Mutex<MockWorkerState>>>>,
    }

    impl MockTransport {
        pub fn register(&self, endpoint: impl Into<String>, state: Arc<Mutex<MockWorkerState>>) {
            self.endpoints.lock().unwrap().insert(endpoint.into(), state);
        }

        fn get_endpoint(&self, endpoint: &str) -> Result<Arc<Mutex<MockWorkerState>>, WorkerError> {
            self.endpoints
                .lock()
                .unwrap()
                .get(endpoint)
                .cloned()
                .ok_or_else(|| WorkerError::Unavailable(format!("endpoint {endpoint} offline")))
        }
    }

    impl WorkerTransport for MockTransport {
        fn capabilities(&self, endpoint: &str, _wire: Wire) -> Result<Value, WorkerError> {
            let w = self.get_endpoint(endpoint)?;
            let state = w.lock().unwrap();
            Ok(json!({
                "authority": state.authority,
                "protocol": 1,
                "jobKinds": [state.job_kind],
                "ready": state.ready,
                "blocked": if state.ready { Value::Null } else { json!("engine_unavailable") },
                "pins": state.pins,
                "limits": {
                    "inputBytes": 67108864,
                    "manifestBytes": 65536,
                    "outputBytes": 134217728,
                    "workers": 1,
                    "queue": 2,
                    "timeoutSeconds": 60
                }
            }))
        }

        fn call(
            &self,
            endpoint: &str,
            _wire: Wire,
            authority: &str,
            op: &str,
            body: Value,
            data: Vec<u8>,
        ) -> Result<(Value, Vec<u8>), WorkerError> {
            let w = self.get_endpoint(endpoint)?;
            let mut state = w.lock().unwrap();
            if state.authority != authority {
                return Err(WorkerError::Remote {
                    code: "authority_mismatch".into(),
                    retryable: false,
                });
            }
            match op {
                "put" => {
                    let kind = body["kind"].as_str().unwrap_or_default().to_string();
                    let sha = body["sha256"].as_str().unwrap_or_default().to_string();
                    let bytes = body["bytes"].as_u64().unwrap_or(0) as usize;
                    if data.len() != bytes || sha256_hex(&data) != sha {
                        return Err(WorkerError::Remote {
                            code: "digest_mismatch".into(),
                            retryable: false,
                        });
                    }
                    state.uploads.insert((kind.clone(), sha.clone()), data);
                    Ok((json!({"kind": kind, "sha256": sha, "bytes": bytes}), Vec::new()))
                }
                "submit" => {
                    let key = body["key"].as_str().unwrap_or_default().to_string();
                    let msha = body["manifestSha256"].as_str().unwrap_or_default().to_string();
                    if let Some(existing) = state.jobs.get(&key) {
                        if existing.manifest_sha256 != msha {
                            return Err(WorkerError::Remote {
                                code: "key_conflict".into(),
                                retryable: false,
                            });
                        }
                        let snap = state.snapshot(existing);
                        return Ok((snap, Vec::new()));
                    }
                    if !state.ready {
                        return Err(WorkerError::Remote {
                            code: "engine_unavailable".into(),
                            retryable: false,
                        });
                    }
                    let manifest_bytes = state
                        .uploads
                        .get(&("manifest".into(), msha.clone()))
                        .cloned()
                        .ok_or_else(|| WorkerError::Remote {
                            code: "missing_input".into(),
                            retryable: false,
                        })?;
                    state.submit_count += 1;
                    let job_id = format!("j-{}-{}", state.authority, state.submit_count);
                    let artifacts = (state.artifact_factory)(&key, &manifest_bytes, &state.uploads);
                    let artifact_descs: Vec<Value> = artifacts
                        .iter()
                        .map(|(role, bytes)| {
                            json!({
                                "role": role,
                                "sha256": sha256_hex(bytes),
                                "bytes": bytes.len()
                            })
                        })
                        .collect();
                    let receipt_obj = if state.job_kind == "slice.v1" {
                        json!({
                            "v": 1,
                            "authority": state.authority,
                            "key": key,
                            "jobId": job_id,
                            "manifestSha256": msha,
                            "state": "succeeded",
                            "execution": 1,
                            "code": "ok",
                            "workerSha256": state.pins["workerSha256"],
                            "packSha256": state.pins["packSha256"],
                            "profilesSha256": state.pins["profilesSha256"],
                            "finishedAt": "2026-12-27T12:00:00Z",
                            "artifacts": artifact_descs
                        })
                    } else {
                        json!({
                            "v": 1,
                            "authority": state.authority,
                            "key": key,
                            "jobId": job_id,
                            "manifestSha256": msha,
                            "state": "succeeded",
                            "execution": 1,
                            "code": "ok",
                            "kind": state.job_kind,
                            "pins": state.pins,
                            "finishedAt": "2026-12-27T12:00:00Z",
                            "artifacts": artifact_descs
                        })
                    };
                    let receipt_bytes = serde_json::to_vec(&receipt_obj).unwrap();
                    let receipt_sha256 = sha256_hex(&receipt_bytes);
                    let job = MockJob {
                        key: key.clone(),
                        job_id,
                        manifest_sha256: msha,
                        state: "succeeded".into(),
                        code: "ok".into(),
                        execution: 1,
                        revision: 3,
                        availability: "retained".into(),
                        receipt_bytes,
                        receipt_sha256,
                        artifacts,
                    };
                    let snap = state.snapshot(&job);
                    state.jobs.insert(key, job);
                    if state.drop_next_submit_reply {
                        state.drop_next_submit_reply = false;
                        return Err(WorkerError::Unavailable("simulated dropped submit reply".into()));
                    }
                    Ok((snap, Vec::new()))
                }
                "lookup" => {
                    let key = body["key"].as_str().unwrap_or_default();
                    let job = state.jobs.get(key).ok_or_else(|| WorkerError::Remote {
                        code: "unknown_key".into(),
                        retryable: false,
                    })?;
                    Ok((state.snapshot(job), Vec::new()))
                }
                "cancel" => {
                    let key = body["key"].as_str().unwrap_or_default().to_string();
                    let msha = body["manifestSha256"].as_str().unwrap_or_default().to_string();
                    if let Some(job) = state.jobs.get(&key) {
                        if job.manifest_sha256 != msha {
                            return Err(WorkerError::Remote {
                                code: "key_conflict".into(),
                                retryable: false,
                            });
                        }
                        let snap = MockWorkerState::snapshot_for(&state.authority, job);
                        return Ok((snap, Vec::new()));
                    }
                    state.submit_count += 1;
                    let job_id = format!("j-{}-{}", state.authority, state.submit_count);
                    let receipt_obj = if state.job_kind == "slice.v1" {
                        json!({
                            "v": 1,
                            "authority": state.authority,
                            "key": key,
                            "jobId": job_id,
                            "manifestSha256": msha,
                            "state": "cancelled",
                            "execution": 0,
                            "code": "cancelled",
                            "workerSha256": Value::Null,
                            "packSha256": Value::Null,
                            "profilesSha256": Value::Null,
                            "finishedAt": "2026-12-27T12:00:00Z",
                            "artifacts": []
                        })
                    } else {
                        json!({
                            "v": 1,
                            "authority": state.authority,
                            "key": key,
                            "jobId": job_id,
                            "manifestSha256": msha,
                            "state": "cancelled",
                            "execution": 0,
                            "code": "cancelled",
                            "kind": state.job_kind,
                            "pins": Value::Null,
                            "finishedAt": "2026-12-27T12:00:00Z",
                            "artifacts": []
                        })
                    };
                    let receipt_bytes = serde_json::to_vec(&receipt_obj).unwrap();
                    let receipt_sha256 = sha256_hex(&receipt_bytes);
                    let job = MockJob {
                        key: key.clone(),
                        job_id,
                        manifest_sha256: msha,
                        state: "cancelled".into(),
                        code: "cancelled".into(),
                        execution: 0,
                        revision: 1,
                        availability: "retained".into(),
                        receipt_bytes,
                        receipt_sha256,
                        artifacts: BTreeMap::new(),
                    };
                    let snap = state.snapshot(&job);
                    state.jobs.insert(key, job);
                    Ok((snap, Vec::new()))
                }
                "get" => {
                    let key = body["key"].as_str().unwrap_or_default();
                    let rsha = body["receiptSha256"].as_str().unwrap_or_default();
                    let role = body["role"].as_str().unwrap_or_default();
                    let job = state.jobs.get(key).ok_or_else(|| WorkerError::Remote {
                        code: "unknown_key".into(),
                        retryable: false,
                    })?;
                    if job.receipt_sha256 != rsha {
                        return Err(WorkerError::Remote {
                            code: "receipt_mismatch".into(),
                            retryable: false,
                        });
                    }
                    let bytes = if role == "receipt" {
                        job.receipt_bytes.clone()
                    } else {
                        job.artifacts.get(role).cloned().ok_or_else(|| WorkerError::Remote {
                            code: "expired".into(),
                            retryable: false,
                        })?
                    };
                    let desc = json!({
                        "role": role,
                        "sha256": sha256_hex(&bytes),
                        "bytes": bytes.len()
                    });
                    Ok((desc, bytes))
                }
                "ack" => {
                    let key = body["key"].as_str().unwrap_or_default();
                    let rsha = body["receiptSha256"].as_str().unwrap_or_default();
                    let snap = {
                        let auth = state.authority.clone();
                        let job = state.jobs.get_mut(key).ok_or_else(|| WorkerError::Remote {
                            code: "unknown_key".into(),
                            retryable: false,
                        })?;
                        if job.receipt_sha256 != rsha {
                            return Err(WorkerError::Remote {
                                code: "receipt_mismatch".into(),
                                retryable: false,
                            });
                        }
                        if job.availability != "acknowledged" {
                            job.availability = "acknowledged".into();
                            job.revision += 1;
                        }
                        MockWorkerState::snapshot_for(&auth, job)
                    };
                    if state.drop_next_ack_reply {
                        state.drop_next_ack_reply = false;
                        return Err(WorkerError::Unavailable("simulated dropped ack reply".into()));
                    }
                    Ok((snap, Vec::new()))
                }
                _ => Err(WorkerError::Remote {
                    code: "bad_request".into(),
                    retryable: false,
                }),
            }
        }
    }
}
