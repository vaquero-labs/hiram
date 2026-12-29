//! CLI-owned STEP worker. Only launched if no gateway was configured.
//! The durable router and job journal are private to local file commands.
use crate::client::GatewayClient;
use crate::http::{HttpServerOptions, ServerHandle, start_server};
use crate::router::RouteStore;
use crate::service::{GatewayConfig, GatewayService, PrincipalPolicy};
use crate::worker::{UnixWorkerTransport, WorkerError, WorkerTransport};
use hiram_wire::{ANALYZE, ANALYZE_V2, Wire};
use serde_json::{Value, json};
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

const V1: &str = "local-stdio:cam";
const V2: &str = "local-stdio:cam-v2";

struct LocalWorkers {
    home: PathBuf,
    v1: OnceLock<Result<ChildChannel, String>>,
    v2: OnceLock<Result<ChildChannel, String>>,
}

impl LocalWorkers {
    fn get(&self, endpoint: &str) -> Result<&ChildChannel, WorkerError> {
        let slot = match endpoint {
            V1 => &self.v1,
            V2 => &self.v2,
            _ => return Err(WorkerError::Unauthorized),
        };
        slot.get_or_init(|| ChildChannel::start(&self.home, endpoint == V2))
            .as_ref()
            .map_err(|message| WorkerError::Unavailable(message.clone()))
    }
}

pub(crate) fn nonce() -> Result<String, String> {
    let mut bytes = [0; 32];
    File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut bytes))
        .map_err(|e| e.to_string())?;
    Ok(hiram_wire::sha256_hex(&bytes))
}

struct ChildChannel {
    stream: Mutex<UnixStream>,
    child: Child,
}

impl Drop for ChildChannel {
    fn drop(&mut self) {
        // The child also observes EOF if the CLI itself dies.
        if let Ok(stream) = self.stream.get_mut() {
            let _ = stream.shutdown(std::net::Shutdown::Both);
        }
        let until = Instant::now() + Duration::from_secs(2);
        while let Ok(None) = self.child.try_wait() {
            if Instant::now() >= until {
                let _ = self.child.kill();
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        let _ = self.child.wait();
    }
}

impl ChildChannel {
    fn start(home: &Path, v2: bool) -> Result<Self, String> {
        let exe = std::env::current_exe().map_err(io_error)?;
        let worker = || {
            let mut cmd = Command::new(&exe);
            cmd.env("HIRAM_HOME", home).arg("cam");
            if v2 {
                cmd.arg("analyze-v2");
            }
            cmd
        };
        let doc = worker().arg("doctor").output().map_err(io_error)?;
        if !doc.status.success() {
            return Err(format!(
                "STEP worker unavailable: {}",
                String::from_utf8_lossy(&doc.stderr)
            ));
        }
        let doc: Value = serde_json::from_slice(&doc.stdout).map_err(|e| e.to_string())?;
        let mut cmd = worker();
        let pins: &[(&str, &str)] = if v2 {
            &[
                ("HIRAM_CAM_V2_WORKER_SHA256", "workerSha256"),
                ("HIRAM_CAM_V2_BREP_PACK_SHA256", "brepPackSha256"),
                ("HIRAM_CAM_V2_OCCT_FP_SHA256", "occtFpSha256"),
            ]
        } else {
            &[
                ("HIRAM_CAM_WORKER_SHA256", "workerSha256"),
                ("HIRAM_CAM_BREP_PACK_SHA256", "brepPackSha256"),
            ]
        };
        for &(variable, field) in pins {
            let pin = doc["pins"][field]
                .as_str()
                .filter(|s| hiram_wire::digest(s))
                .ok_or("missing local STEP pin")?;
            if std::env::var_os(variable).is_some_and(|value| value != pin) {
                return Err(format!("{variable} differs from the local build"));
            }
            cmd.env(variable, pin);
        }
        let (stream, peer) = UnixStream::pair().map_err(io_error)?;
        let input = OwnedFd::from(peer.try_clone().map_err(io_error)?);
        let child = cmd
            .args(["serve", "--stdio"])
            .stdin(Stdio::from(input))
            .stdout(Stdio::from(OwnedFd::from(peer)))
            .stderr(Stdio::null())
            .spawn()
            .map_err(io_error)?;
        drop(cmd);
        let transport = ChildChannel {
            stream: Mutex::new(stream),
            child,
        };
        let wire = if v2 { ANALYZE_V2 } else { ANALYZE };
        let (capabilities, _) = transport
            .request(wire, None, "capabilities", json!({}), vec![])
            .map_err(|e| e.to_string())?;
        if capabilities["ready"] != true || capabilities["pins"] != doc["pins"] {
            return Err(format!(
                "local STEP worker not ready: {}",
                capabilities["blocked"]
            ));
        }
        Ok(transport)
    }

    fn request(
        &self,
        wire: Wire,
        authority: Option<&str>,
        op: &str,
        body: Value,
        data: Vec<u8>,
    ) -> Result<(Value, Vec<u8>), WorkerError> {
        let mut stream = self.stream.lock().map_err(|_| WorkerError::BadFrame)?;
        UnixWorkerTransport::exchange_frame(
            &mut stream,
            wire,
            authority,
            op,
            body,
            data,
            Duration::from_secs(65),
            false,
        )
    }
}

impl WorkerTransport for LocalWorkers {
    fn capabilities(&self, endpoint: &str, wire: Wire) -> Result<Value, WorkerError> {
        self.get(endpoint)?
            .request(wire, None, "capabilities", json!({}), vec![])
            .map(|(v, _)| v)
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
        self.get(endpoint)?
            .request(wire, Some(authority), op, body, data)
    }
}

pub(crate) struct Session {
    pub client: GatewayClient,
    _server: ServerHandle,
    // Keep the lock until the server and journal owner have stopped.
    _lock: File,
}

impl Session {
    pub fn open(root: &Path) -> Result<Self, String> {
        let home = root.join("local-files");
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&home)
            .map_err(io_error)?;
        let meta = fs::symlink_metadata(&home).map_err(io_error)?;
        // SAFETY: geteuid takes no pointers.
        if !meta.is_dir() || meta.mode() & 0o077 != 0 || meta.uid() != unsafe { libc::geteuid() } {
            return Err(format!("expected private directory {}", home.display()));
        }
        let lock = File::options()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(home.join("session.lock"))
            .map_err(io_error)?;
        lock.lock().map_err(io_error)?;
        let transport = Arc::new(LocalWorkers {
            home: home.clone(),
            v1: OnceLock::new(),
            v2: OnceLock::new(),
        });
        let token = nonce()?;
        let cfg = GatewayConfig {
            principals: vec![PrincipalPolicy {
                name: "local".into(),
                token: token.clone(),
                allowed_profiles: ["cam".into(), "cam-v2".into()].into(),
            }],
            profile_endpoints: [("cam".into(), V1.into()), ("cam-v2".into(), V2.into())].into(),
            ..Default::default()
        };
        let store = RouteStore::open(&home.join("router.db"))
            .map_err(|e| format!("local router: {e:?}"))?;
        let service = Arc::new(GatewayService::new(store, transport, cfg));
        let server = start_server(
            service,
            HttpServerOptions {
                listen_addr: ([127, 0, 0, 1], 0).into(),
                ..Default::default()
            },
        )
        .map_err(io_error)?;
        Ok(Self {
            client: GatewayClient::new(server.base_url(), token)?,
            _server: server,
            _lock: lock,
        })
    }
}

fn io_error(e: io::Error) -> String {
    format!("local STEP session: {e}")
}
