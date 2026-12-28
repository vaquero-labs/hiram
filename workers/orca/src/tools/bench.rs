//! Measure upload through verified ACK. Each slot count uses a fresh journal.
use super::{
    Result,
    metrics::{self, ms, round, summary},
    models::{self, Parts},
    new_dir, save,
    session::{Worker, sandbox},
};
use crate::{
    journal::{Pins, private_dir},
    orca::{Config, Engine},
    sha256,
    sqlite::Db,
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::thread::sleep;
use std::time::{Duration, Instant};

struct Options {
    slots: Vec<usize>,
    jobs: usize,
    restarts: usize,
    examples: bool,
    brief: bool,
    out: Option<PathBuf>,
    save: Option<PathBuf>,
    hardware: Option<String>,
}

fn options(args: &[String]) -> Result<Options> {
    let mut opt = Options {
        slots: vec![1],
        jobs: 30,
        restarts: 3,
        examples: false,
        brief: false,
        out: None,
        save: None,
        hardware: None,
    };
    let mut seen = HashSet::new();
    let mut args = args.iter().peekable();
    while let Some(flag) = args.next() {
        if !seen.insert(flag) {
            return Err(format!("Repeated {flag}").into());
        }
        let mut next = || args.next().filter(|s| !s.starts_with("--")).ok_or("Missing argument");
        match flag.as_str() {
            "--brief" => opt.brief = true,
            "--examples" => opt.examples = true,
            "--jobs" => opt.jobs = next()?.parse()?,
            "--restarts" => opt.restarts = next()?.parse()?,
            "--out" => opt.out = Some(next()?.into()),
            "--save" => opt.save = Some(next()?.into()),
            "--hardware" => opt.hardware = Some(next()?.clone()),
            "--workers" => {
                opt.slots.clear();
                while let Some(n) = args.next_if(|s| !s.starts_with('-')) {
                    let slot: usize = n.parse()?;
                    if !(1..=4).contains(&slot) || opt.slots.contains(&slot) {
                        return Err("Supply unique worker counts from 1 to 4".into());
                    }
                    opt.slots.push(slot);
                }
            }
            _ => return Err(format!("Unexpected option {flag}").into()),
        }
    }
    if opt.slots.is_empty() || opt.slots.iter().any(|&n| n > opt.jobs) || opt.restarts == 0 {
        return Err("Supply at least one job per slot and one restart".into());
    }
    if opt.out.as_ref().is_some_and(|p| p.exists()) {
        return Err("Choose a new output path".into());
    }
    if opt.save.as_ref().is_some_and(|p| p.exists() || opt.slots.len() != 1) {
        return Err("--save requires a new directory and one worker setting".into());
    }
    Ok(opt)
}

struct Job {
    key: String,
    id: String,
    hash: String,
    name: &'static str,
    start: Instant,
    interruption: Option<(Instant, f64)>,
}

impl Job {
    fn intent(&self) -> Value {
        json!({"key":self.key,"manifestSha256":self.hash})
    }

    fn verify(&self, worker: &mut Worker, state: &Value, save_to: Option<&Path>) -> Result<Value> {
        let expected = if self.interruption.is_some() { 2 } else { 1 };
        if state["jobId"] != self.id
            || state["execution"] != expected
            || state["metadata"]["part"] != self.name
            || state["tags"] != json!(["bench"])
        {
            return Err(format!("Unexpected result {state}").into());
        }
        let files = worker.fetch(state, &self.key, &self.hash)?;
        if state["state"] != "succeeded" {
            return Err(format!(
                "{} ({}) {} with {} after {:.1} s. Verified receipt {}.",
                self.key,
                self.name,
                state["state"].as_str().unwrap_or("?"),
                state["code"].as_str().unwrap_or("?"),
                self.start.elapsed().as_secs_f64(),
                state["receiptSha256"]
            )
            .into());
        }
        let report: Value = serde_json::from_slice(&files.report)?;
        let checks = &report["validation"];
        let layers = match self.name {
            "box" => 150,
            "lid" => 125,
            _ => 30,
        };
        if report["layers"] != layers
            || checks["profilesMatch"] != true
            || checks["strict"] != true
            || checks["modifierCount"] != usize::from(self.name == "reinforced")
        {
            return Err("Wrong slice".into());
        }
        if let Some(folder) = save_to {
            files.save(&folder.join(self.name), false)?;
        }
        worker.ack(state)
    }
}

#[derive(Default)]
struct Batch {
    done: Vec<(Job, Value)>,
    times: BTreeMap<&'static str, Vec<f64>>,
    by_part: BTreeMap<&'static str, Vec<f64>>,
    recovery: Vec<Value>,
    wall: f64,
}

impl Batch {
    fn time(&mut self, name: &'static str, start: Instant) {
        self.times.entry(name).or_default().push(ms(start));
    }

    fn submit(
        &mut self,
        worker: &mut Worker,
        key: String,
        (name, project): &(&'static str, Vec<u8>),
    ) -> Result<Job> {
        let mut manifest = json!(worker.pins);
        manifest["kind"] = json!("slice.v1");
        manifest["plate"] = json!(1);
        manifest["planSha256"] = json!(sha256(key.as_bytes()));
        manifest["project"] = json!({"bytes":project.len(),"sha256":sha256(project)});
        let bytes = serde_json::to_vec(&manifest)?;
        let hash = sha256(&bytes);
        let start = Instant::now();
        worker.upload(project, &bytes)?;
        let begin = Instant::now();
        let first = worker.call(
            "submit",
            json!({"key":key,"manifestSha256":hash,
                                 "tags":["bench"],"metadata":{"part":name}}),
        )?;
        self.time("submit", begin);
        if first["state"] != "queued" || first["execution"] != 0 {
            return Err("Key was reused".into());
        }
        let id = first["jobId"].as_str().ok_or("Missing job ID")?.to_owned();
        let job = Job { key, id, hash, name, start, interruption: None };
        let begin = Instant::now();
        let same = worker.call("submit", job.intent())?;
        self.time("replay", begin);
        if same["jobId"] != job.id
            || same["tags"] != json!(["bench"])
            || same["metadata"] != json!({"part":name})
        {
            return Err("Replay changed identity".into());
        }
        Ok(job)
    }
}

fn batch(
    worker: &mut Worker,
    parts: &Parts,
    count: usize,
    slots: usize,
    prefix: &str,
    save_to: Option<&Path>,
) -> Result<Batch> {
    let start = Instant::now();
    let mut batch = Batch::default();
    let mut active = Vec::new();
    let mut launched = 0;
    while batch.done.len() < count {
        while launched < count && active.len() < slots {
            let mut job =
                batch.submit(worker, format!("{prefix}-{launched}"), &parts[launched % parts.len()])?;
            launched += 1;
            // Interrupt exactly once per admission, never on subsequent polls.
            if prefix == "fault" {
                worker.wait_running(&job.key)?;
                let kill = Instant::now();
                worker.restart()?;
                job.interruption = Some((kill, ms(kill)));
            }
            active.push(job);
        }
        let mut i = 0;
        while i < active.len() {
            let job = &active[i];
            if job.start.elapsed().as_secs() >= 660 {
                return Err("Timed out waiting for terminal job".into());
            }
            let begin = Instant::now();
            let state = worker.call("lookup", json!({"key":job.key}))?;
            batch.time("lookup", begin);
            if state["jobId"] != job.id {
                return Err("Job ID changed".into());
            }
            if state["receiptSha256"].is_null() {
                i += 1;
                continue;
            }
            let folder = save_to.filter(|_| !batch.by_part.contains_key(job.name));
            let ack = job.verify(worker, &state, folder)?;
            let elapsed = ms(job.start);
            batch.times.entry("endToEnd").or_default().push(elapsed);
            batch.by_part.entry(job.name).or_default().push(elapsed);
            if let Some((kill, ready)) = job.interruption {
                batch.recovery.push(json!({"readyMs":round(ready,100.),"throughAckMs":round(ms(kill),100.)}));
            }
            batch.done.push((active.remove(i), ack));
        }
        if active.len() == slots || !active.is_empty() && launched == count {
            sleep(Duration::from_millis(10));
        }
    }
    batch.wall = start.elapsed().as_secs_f64();
    if batch.done.iter().map(|(job, _)| &job.id).collect::<HashSet<_>>().len() != count {
        return Err("Job IDs collided".into());
    }
    Ok(batch)
}

fn check_journal(path: &Path, total: usize, restarts: usize) -> Result<()> {
    let db = Db::read_only(path)?;
    for (sql, expected) in [
        ("PRAGMA integrity_check", "ok".to_string()),
        ("PRAGMA journal_mode", "wal".to_string()),
        ("SELECT count(*) FROM jobs WHERE state='succeeded' AND receipt IS NOT NULL", total.to_string()),
        ("SELECT count(*) FROM outputs", total.to_string()),
        ("SELECT count(*) FROM events WHERE reason='claimed'", (total + restarts).to_string()),
    ] {
        if db.one(sql, &[])?.text(0)? != expected {
            return Err(format!("Journal check failed ({sql})").into());
        }
    }
    Ok(())
}

fn measure(home: &Path, pins: &Pins, parts: &Parts, opt: &Options, slots: usize) -> Result<Value> {
    new_dir(&home.join("config"))?;
    let mut config = Config { workers: slots, ..Config::default() };
    if opt.examples {
        config.approved_projects = parts.iter().map(|(_, data)| sha256(data)).collect();
    }
    save(&home.join("config/worker.json"), serde_json::to_vec(&config)?)?;
    let mut worker = Worker::new(home, pins, true);
    let before = metrics::cpu()?;
    let start = Instant::now();
    let pid = worker.open()?;
    let startup = ms(start);
    let idle = metrics::idle(pid);
    let warm = batch(&mut worker, parts, 2, 1, "warm", None)?;
    let (load, memory) =
        metrics::sample(pid, || batch(&mut worker, parts, opt.jobs, slots, "load", opt.save.as_deref()))?;
    worker.close()?;
    let cpu = metrics::cpu()? - before;
    let db = home.join("data/journal.sqlite3");
    let size = db.metadata()?.len();
    worker.open()?;
    let fault = batch(&mut worker, parts, opt.restarts, 1, "fault", None)?;
    let start = Instant::now();
    worker.restart()?;
    let restart = ms(start);
    for (job, ack) in warm.done.iter().chain(&load.done).chain(&fault.done) {
        let replay = worker.call("submit", job.intent())?;
        if replay != *ack || job.verify(&mut worker, &replay, None)? != *ack {
            return Err("Committed output or ACK changed after restart".into());
        }
    }
    worker.close()?;
    let total = opt.jobs + 2 + opt.restarts;
    check_journal(&db, total, opt.restarts)?;
    let summaries = |samples: &BTreeMap<&'static str, Vec<f64>>| {
        samples.iter().map(|(&k, v)| (k, summary(v))).collect::<BTreeMap<_, _>>()
    };
    Ok(json!({"workers":slots,"jobs":opt.jobs,"startupMs":round(startup,100.),"idleRssBytes":idle,
        "memory":memory,"journalBytesAfterWarmupAndLoad":size,"cpuSecondsIncludingStartupAndWarmup":round(cpu,1000.),
        "wallSeconds":round(load.wall,10000.),"jobsPerMinute":round(opt.jobs as f64 * 60./load.wall,100.),
        "latencyMs":summaries(&load.times),"byPartMs":summaries(&load.by_part),
        "jobMs":load.times["endToEnd"].iter().map(|v| round(*v,1000.)).collect::<Vec<_>>(),
        "recovery":fault.recovery,"finalRestartMs":round(restart,100.),"reverifiedAfterRestart":total}))
}

pub(super) fn run(home: &Path, args: &[String]) -> Result<()> {
    if let [show, path] = args
        && show == "--show"
    {
        return metrics::show(&fs::read(path)?);
    }
    let opt = options(args)?;
    Config::read(home)?;
    let pins = Engine::load(home)?.pins;
    let parts = models::parts(opt.examples)?;
    let data = home.join("data");
    private_dir(&data)?;
    if let Some(folder) = &opt.save {
        new_dir(folder)?;
        if opt.examples {
            save(&folder.join("NOTICES.txt"), super::model_notices())?;
        }
    }
    let mut report = json!({"platform":super::SYSTEM,"osVersion":metrics::version()?,
        "arch":super::ARCH,"hardware":opt.hardware,"logicalCPUs":std::thread::available_parallelism()?.get(),
        "physicalBytes":metrics::physical_bytes(),"workerBytes":std::env::current_exe()?.metadata()?.len(),
        "pins":pins,"fixtures":{},"savedOutputs":opt.save.is_some(),"runs":[]});
    for (name, bytes) in &parts {
        report["fixtures"][name] = json!({"bytes":bytes.len(),"sha256":sha256(bytes)});
    }
    for &slots in &opt.slots {
        eprintln!("Measuring {slots} slot(s), {} jobs, {} interruptions", opt.jobs, opt.restarts);
        let scratch = sandbox(home, &data)?;
        let run = measure(&scratch.path().join("orca"), &pins, &parts, &opt, slots)
            .map_err(|e| format!("Stopped at {slots} slot(s). {e} No partial report written."))?;
        report["runs"].as_array_mut().unwrap().push(run);
    }
    if let Some(path) = &opt.out {
        save(path, format!("{report:#}\n"))?;
    }
    if opt.brief || opt.out.is_some() {
        println!("{}", metrics::table(&report)?);
    } else {
        println!("{report:#}");
    }
    Ok(())
}

#[test]
fn rejects_incomplete_or_duplicate_runs() {
    for flags in [
        "--workers 1 1",
        "--workers 5",
        "--jobs 1 --workers 2",
        "--restarts 0",
        "--workers 2 4 --save output",
        "--show file --brief",
        "--workers",
    ] {
        assert!(options(&flags.split_whitespace().map(String::from).collect::<Vec<_>>()).is_err());
    }
}
