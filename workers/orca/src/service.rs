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
