use crate::journal::{Journal, Orca, Outputs, Pins, private_dir};
use crate::orca::{Config, Engine};
use crate::project::BUILT_INS;
use crate::protocol::*;
use crate::{Result, sha256};
use hiram_runtime::service::{self, Executor};
use serde_json::json;
use std::path::Path;
use std::sync::atomic::AtomicBool;

impl Executor<Orca> for Engine {
    fn pins(&self) -> &Pins {
        &self.pins
    }

    fn run(
        &self,
        inputs: Vec<Vec<u8>>,
        manifest: Manifest,
        timeout: u64,
        cancel: &AtomicBool,
        lock: std::fs::File,
    ) -> Result<Outputs> {
        self.slice(&inputs[0], &manifest, timeout, cancel, Some(lock))
    }

    fn blocks_queue(code: &str) -> bool {
        matches!(
            code,
            "engine_unavailable"
                | "engine_terminated"
                | "invalid_pack"
                | "pack_missing"
                | "profile_unapproved"
        )
    }
}

pub fn serve(home: &Path, config: Config, pipes: bool) -> Result<()> {
    let gate = crate::tools::migrate::guard(home)?;
    private_dir(home)?;
    let mut db = Journal::open(&home.join("data"), config.queue_limit)?;
    drop(gate);
    db.adapter.approved_projects = config.approved_projects.clone();
    db.collect()?;
    let engine = Engine::load(home);
    let pins = engine.as_ref().ok().map(|e| &e.pins);
    let mut projects = config.approved_projects.clone();
    projects.extend(BUILT_INS.map(sha256));
    let capabilities = json!({
        "authority":db.authority, "protocol":1, "ready":engine.is_ok(), "pins":pins,
        "blocked":engine.as_ref().err(), "jobKinds":["slice.v1"], "ioBackend":"portable",
        "platform":format!("{}-{}",std::env::consts::OS,std::env::consts::ARCH),
        "limits":{"projectBytes":MAX_PROJECT,"manifestBytes":MAX_HEADER,
                  "outputBytes":MAX_OUTPUT,"workers":config.workers,
                  "queue":config.queue_limit,"timeoutSeconds":config.timeout_seconds},
        "approvedProjects":projects,
    });
    service::serve(
        &db,
        engine.ok(),
        capabilities,
        config.workers,
        config.timeout_seconds,
        (!pipes).then_some(home.join("run/worker.sock")),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use hiram_runtime::platform::{OutputCapture, ProcessLimits, Scratch, random_id, run_monitored};
    use serde_json::Value;
    use std::fs;
    use std::os::unix::fs::DirBuilderExt;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    fn test_pins() -> Pins {
        Pins {
            worker_sha256: "1".repeat(64),
            pack_sha256: "2".repeat(64),
            profiles_sha256: "3".repeat(64),
        }
    }

    fn pid_is_gone(pid: libc::pid_t) -> bool {
        if pid <= 0 {
            return true;
        }
        // SAFETY: kill(pid, 0) checks process existence without delivering any signal.
        let rc = unsafe { libc::kill(pid, 0) };
        rc == -1 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
    }

    #[test]
    fn orca_recovery_worker_helper() {
        let Ok(data_str) = std::env::var("HIRAM_ORCA_UNIT_RECOVERY_DATA") else {
            return;
        };
        let sig = PathBuf::from(std::env::var("HIRAM_ORCA_UNIT_RECOVERY_SIG").unwrap());
        let data = PathBuf::from(data_str);
        let pins = test_pins();
        let db = Journal::open(&data, 1).unwrap();
        let claim = db.claim(&pins).unwrap().unwrap();
        let scratch = Scratch::new(&data.join("active")).unwrap();
        fs::write(scratch.path().join("prepared.3mf"), &claim.inputs[0]).unwrap();
        let lock = db.active_lock().unwrap();
        let mut cmd = Command::new("/bin/sh");
        cmd.args([
            "-c",
            "(sleep 30) & \
             GPID=$!; \
             printf '%s\\n%s\\n%s\\n' \"$1\" \"$$\" \"$GPID\" > \"$2.tmp\"; \
             mv \"$2.tmp\" \"$2\"; \
             sleep 30",
            "sh",
        ])
        .arg(&claim.token)
        .arg(&sig);
        let _ = run_monitored(
            &mut cmd,
            30,
            Some(&AtomicBool::new(false)),
            Some(lock),
            ProcessLimits::default(),
            OutputCapture::diagnostics(4096),
        );
    }

    /// Mirrors `workers/orca/tests/live.rs::live_restart` end-to-end against Orca's real
    /// `Journal`, `BASELINE` 3MF fixture, `QuotaPolicy`, `Scratch` under `data/active`,
    /// and `platform::run_monitored`, proving automatic lock release, descendant fencing,
    /// clean `data/active`, `execution == 2`, and one verified terminal `slice.v1` receipt.
    #[test]
    fn orca_live_interruption_recovers_lock_scratch_and_completes_execution_two() {
        let root = std::env::temp_dir()
            .join(format!("hiram-orca-rec-{}-{}", std::process::id(), random_id().unwrap()));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let root = root.canonicalize().unwrap();
        let data = root.join("data");
        let pins = test_pins();
        let body = crate::orca::BASELINE;
        let mut manifest = Manifest::parse(include_bytes!("../spec/v1/manifest.json")).unwrap();
        manifest.project = Project { sha256: sha256(body), bytes: body.len() };
        let raw = serde_json::to_vec(&manifest).unwrap();
        let mh = sha256(&raw);

        let admitted = {
            let db = Journal::open(&data, 1).unwrap();
            db.handle(
                Op::Put(Put { kind: "project".into(), sha256: sha256(body), bytes: body.len() }, body.to_vec()),
                None,
                &Value::Null,
            )
            .unwrap();
            db.handle(
                Op::Put(Put { kind: "manifest".into(), sha256: mh.clone(), bytes: raw.len() }, raw.clone()),
                None,
                &Value::Null,
            )
            .unwrap();
            let first = db
                .handle(Op::Submit("boss".into(), mh.clone(), Default::default()), Some(&pins), &Value::Null)
                .unwrap()
                .0;
            assert_eq!(
                first,
                db.handle(Op::Submit("boss".into(), mh.clone(), Default::default()), Some(&pins), &Value::Null)
                    .unwrap()
                    .0
            );
            first
        };

        let sig = root.join("orca-sig.txt");
        let mut worker = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "service::tests::orca_recovery_worker_helper", "--nocapture"])
            .env("HIRAM_ORCA_UNIT_RECOVERY_DATA", &data)
            .env("HIRAM_ORCA_UNIT_RECOVERY_SIG", &sig)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();

        let dl = Instant::now() + Duration::from_secs(10);
        while !sig.exists() {
            assert!(Instant::now() < dl, "orca recovery worker never reached slice phase");
            assert!(worker.try_wait().unwrap().is_none(), "orca worker exited before kill point");
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(
            fs::read_dir(data.join("active"))
                .unwrap()
                .flatten()
                .any(|e| e.path().join("prepared.3mf").is_file()),
            "expected prepared.3mf inside active scratch before SIGKILL"
        );
        let info = fs::read_to_string(&sig).unwrap();
        let mut lines = info.lines();
        let stale_token = lines.next().unwrap().to_owned();
        let cpid: libc::pid_t = lines.next().unwrap().parse().unwrap();
        let gpid: libc::pid_t = lines.next().unwrap().parse().unwrap();

        // Abruptly SIGKILL the Orca worker mid-slice (exact live_restart failure trigger).
        worker.kill().unwrap();
        let _ = worker.wait();

        // Journal::open must automatically acquire worker.lock + active.lock well within 5 s.
        let t0 = Instant::now();
        let db = loop {
            match Journal::open(&data, 1) {
                Ok(db) => break db,
                Err("spool_locked") if t0.elapsed() < Duration::from_secs(5) => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(code) => panic!("orca journal recovery failed: {code}"),
            }
        };
        assert!(t0.elapsed() < Duration::from_secs(5));

        // Verify both child and grandchild exited automatically with zero manual intervention.
        let pdl = Instant::now() + Duration::from_secs(3);
        for pid in [cpid, gpid] {
            while !pid_is_gone(pid) {
                assert!(Instant::now() < pdl, "descendant pid {pid} survived orca SIGKILL");
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        assert_eq!(fs::read_dir(data.join("active")).unwrap().count(), 0);
        assert_eq!(
            db.finish("boss", &stale_token, Err("engine_failed")),
            Err("stale_execution")
        );

        // Execution 2 runs cleanly on the same job and commits ONE terminal receipt.
        let claim2 = db.claim(&pins).unwrap().unwrap();
        assert_eq!(claim2.key, "boss");
        assert_eq!(claim2.inputs[0], body);
        let scratch2 = Scratch::new(&data.join("active")).unwrap();
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "printf 'PK\\003\\004sliced' > \"$1/out.3mf\"", "sh"])
            .arg(scratch2.path());
        let mon = run_monitored(
            &mut cmd,
            10,
            Some(&AtomicBool::new(false)),
            Some(db.active_lock().unwrap()),
            ProcessLimits::default(),
            OutputCapture::diagnostics(4096),
        )
        .unwrap();
        assert!(mon.status.success());
        let pkg = fs::read(scratch2.path().join("out.3mf")).unwrap();
        drop(scratch2);
        let report = serde_json::to_vec(&json!({"estimatedSeconds": 42, "filamentGrams": 12.5})).unwrap();
        db.finish(&claim2.key, &claim2.token, Ok(Outputs { package: pkg.clone(), report: report.clone() }))
            .unwrap();

        let job = db
            .handle(Op::Submit("boss".into(), mh, Default::default()), Some(&pins), &Value::Null)
            .unwrap()
            .0;
        assert_eq!(job["jobId"], admitted["jobId"]);
        assert_eq!(job["execution"], 2);
        assert_eq!(job["state"], "succeeded");
        let rhash = job["receiptSha256"].as_str().unwrap().to_owned();
        let receipt = db
            .handle(Op::Get("boss".into(), rhash.clone(), "receipt".into()), None, &Value::Null)
            .unwrap()
            .1;
        assert_eq!(sha256(&receipt), rhash);
        let rbody: Value = serde_json::from_slice(&receipt).unwrap();
        for entry in rbody["artifacts"].as_array().unwrap() {
            let role = entry["role"].as_str().unwrap();
            let bytes = db
                .handle(Op::Get("boss".into(), rhash.clone(), role.into()), None, &Value::Null)
                .unwrap()
                .1;
            assert_eq!(entry["sha256"], sha256(&bytes));
            assert_eq!(entry["bytes"], bytes.len());
        }
        db.handle(Op::Ack("boss".into(), rhash.clone()), None, &Value::Null).unwrap();
        assert_eq!(
            db.handle(Op::Get("boss".into(), rhash, "receipt".into()), None, &Value::Null)
                .unwrap()
                .1,
            receipt
        );
        assert_eq!(fs::read_dir(data.join("active")).unwrap().count(), 0);
        assert_eq!(db.accounting().unwrap(), db.recount().unwrap());
        drop(db);
        let _ = fs::remove_dir_all(&root);
    }
}
