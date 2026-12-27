//! Exercise the real v1 service in an isolated home, including process loss.
use super::{Result, Scratch, new_dir, save};
use crate::{client, journal::Pins, protocol::Reply, sha256};
use serde_json::{Value, json};
use std::fs::File;
use std::os::fd::OwnedFd;
use std::os::unix::process::CommandExt;
use std::os::unix::{fs::symlink, net::UnixStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

pub(super) fn sandbox(source: &Path, parent: &Path) -> Result<Scratch> {
    let home = Scratch::new(parent)?;
    new_dir(&home.path().join("orca"))?;
    for entry in ["bin", "orca-2.5.3"] {
        symlink(source.join(entry), home.path().join("orca").join(entry))?;
    }
    Ok(home)
}

pub(super) struct Worker<'a> {
    home: &'a Path,
    pub pins: &'a Pins,
    authority: Option<String>,
    stdio: bool,
    pipes: Option<UnixStream>,
    child: Option<Child>,
}

impl Drop for Worker<'_> {
    fn drop(&mut self) {
        if let Some(child) = &mut self.child {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl<'a> Worker<'a> {
    pub fn new(home: &'a Path, pins: &'a Pins, stdio: bool) -> Self {
        Self { home, pins, stdio, authority: None, child: None, pipes: None }
    }

    pub fn open(&mut self) -> Result<u32> {
        let mut cmd = Command::new(std::env::current_exe()?);
        cmd.arg0("hiram-orca").arg("serve").env("HIRAM_HOME", self.home.parent().unwrap()).stderr(Stdio::null());
        if self.stdio {
            let (parent, child) = UnixStream::pair()?;
            cmd.arg("--stdio").stdin(OwnedFd::from(child.try_clone()?)).stdout(OwnedFd::from(child));
            self.pipes = Some(parent);
        } else {
            cmd.stdin(Stdio::null()).stdout(Stdio::null());
        }
        let child = cmd.spawn()?;
        let pid = child.id();
        self.child = Some(child);
        let start = Instant::now();
        let caps = loop {
            if let Some(status) = self.child.as_mut().unwrap().try_wait()? {
                return Err(format!("Test supervisor exited ({status})").into());
            }
            match self.request("capabilities", json!({}), vec![]) {
                Err("unavailable") if !self.stdio && start.elapsed().as_secs() < 15 => {
                    sleep(Duration::from_millis(30))
                }
                result => break result?.0,
            }
        };
        if caps["ready"] != true || caps["pins"] != json!(self.pins) {
            return Err(format!("Supervisor unavailable or pins changed ({caps})").into());
        }
        let id = caps["authority"].as_str().ok_or("Missing authority")?;
        if self.authority.as_deref().is_some_and(|old| old != id) {
            return Err("Authority changed on restart".into());
        }
        self.authority = Some(id.to_owned());
        Ok(pid)
    }

    pub fn close(&mut self) -> Result<()> {
        self.pipes.take();
        let start = Instant::now();
        let child = self.child.as_mut().unwrap();
        while child.try_wait()?.is_none() {
            if start.elapsed().as_secs() >= 15 {
                return Err("Drain timed out".into());
            }
            sleep(Duration::from_millis(5));
        }
        if !child.wait()?.success() {
            return Err("Supervisor failed to drain".into());
        }
        self.child = None;
        Ok(())
    }

    pub fn restart(&mut self) -> Result<()> {
        let child = self.child.as_mut().unwrap();
        child.kill()?;
        child.wait()?;
        self.child = None;
        self.pipes = None;
        // An orphaned engine can still own the inherited lock.
        let lock = File::open(self.home.join("data/worker.lock"))?;
        let start = Instant::now();
        loop {
            match lock.try_lock() {
                Ok(()) => break,
                Err(std::fs::TryLockError::WouldBlock) if start.elapsed().as_secs() < 330 => {
                    sleep(Duration::from_millis(10))
                }
                Err(e) => return Err(e.into()),
            }
        }
        drop(lock);
        self.open()?;
        Ok(())
    }

    pub fn wait_running(&mut self, key: &str) -> Result<()> {
        let start = Instant::now();
        loop {
            let active = self.home.join("data/active");
            if active.read_dir()?.flatten().any(|e| e.path().join("prepared.3mf").is_file()) {
                break;
            }
            if start.elapsed().as_secs() >= 30 {
                return Err("No execution to interrupt".into());
            }
            sleep(Duration::from_millis(5));
        }
        sleep(Duration::from_millis(50));
        if self.call("lookup", json!({"key":key}))?["state"] != "running" {
            return Err("Missed interruption point".into());
        }
        Ok(())
    }

    fn request(&mut self, op: &str, body: Value, data: Vec<u8>) -> crate::Result<Reply> {
        let authority = self.authority.as_deref();
        let Reply(frame, bytes) = match &mut self.pipes {
            Some(pipes) => client::exchange(pipes, true, authority, op, body, data)?,
            None => client::call(self.home, authority, op, body, data)?,
        };
        if frame["ok"] != true {
            eprintln!("{op} failed ({})", frame["error"]);
            return Err("service_error");
        }
        Ok(Reply(frame["body"].clone(), bytes))
    }

    pub fn call(&mut self, op: &str, body: Value) -> Result<Value> {
        Ok(self.request(op, body, vec![])?.0)
    }

    pub fn upload(&mut self, project: &[u8], manifest: &[u8]) -> Result<()> {
        for (kind, data) in [("project", project), ("manifest", manifest)] {
            let desc = json!({"kind":kind,"sha256":sha256(data),"bytes":data.len()});
            if self.request("put", desc.clone(), data.to_vec())?.0 != desc {
                return Err("Upload descriptor mismatch".into());
            }
        }
        Ok(())
    }

    pub fn fetch(&mut self, job: &Value, key: &str, hash: &str) -> Result<Files> {
        if job["authority"] != self.authority.as_deref().ok_or("Missing authority")?
            || job["key"] != key
            || job["manifestSha256"] != hash
        {
            return Err("Unexpected job identity".into());
        }
        let pins = self.pins;
        verified(job, pins, |role| {
            let body = json!({"key":key, "role":role, "receiptSha256":job["receiptSha256"]});
            Ok(self.request("get", body, vec![])?.1)
        })
    }

    pub fn ack(&mut self, job: &Value) -> Result<Value> {
        let handle = json!({"key":job["key"], "receiptSha256":job["receiptSha256"]});
        let ack = self.call("ack", handle)?;
        if ack["availability"] != "acknowledged"
            || ack["receiptSha256"] != job["receiptSha256"]
            || ack["jobId"] != job["jobId"]
        {
            return Err("Wrong ACK".into());
        }
        Ok(ack)
    }
}

#[derive(Default)]
pub(super) struct Files {
    pub receipt: Vec<u8>,
    pub package: Vec<u8>,
    pub report: Vec<u8>,
}

impl Files {
    pub fn save(&self, folder: &Path, proof: bool) -> Result<()> {
        new_dir(folder)?;
        let names = if proof {
            ["receipt", "report", "sliced_package"]
        } else {
            ["receipt.json", "report.json", "candidate.gcode.3mf"]
        };
        for (name, bytes) in names.into_iter().zip([&self.receipt, &self.report, &self.package]) {
            save(&folder.join(name), bytes)?;
        }
        Ok(())
    }
}

// Complete all identity, membership and content checks before exposing an ACK path.
fn verified(job: &Value, pins: &Pins, mut get: impl FnMut(&str) -> Result<Vec<u8>>) -> Result<Files> {
    let mut files = Files { receipt: get("receipt")?, ..Default::default() };
    if job["receiptSha256"] != sha256(&files.receipt) {
        return Err("Corrupt receipt".into());
    }
    let receipt: Value = serde_json::from_slice(&files.receipt)?;
    let identity = ["authority", "key", "jobId", "execution", "manifestSha256", "state", "code"];
    if receipt["v"] != 1
        || identity.iter().any(|k| job[*k].is_null() || job[*k] != receipt[*k])
        || json!(pins).as_object().unwrap().iter().any(|(k, v)| receipt[k] != *v)
    {
        return Err("Receipt identity mismatch".into());
    }
    let artifacts = receipt["artifacts"].as_array().ok_or("Missing artifacts")?;
    let success = job["state"] == "succeeded";
    if artifacts.len() != if success { 2 } else { 0 } {
        return Err("Wrong artifact set".into());
    }
    if success {
        let items = serde_json::from_value::<Vec<crate::protocol::Artifact>>(receipt["artifacts"].clone())?;
        crate::protocol::SLICE.artifacts(&items)?;
        for (role, bytes) in [("report", &mut files.report), ("sliced_package", &mut files.package)] {
            let item = artifacts.iter().find(|d| d["role"] == role).ok_or("Wrong artifact set")?;
            *bytes = get(role)?;
            if item["bytes"] != bytes.len() || item["sha256"] != sha256(bytes) {
                return Err("Corrupt output".into());
            }
        }
    }
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_receipt_is_checked_without_fetching_outputs() {
        let record: Value =
            serde_json::from_str(include_str!("../../benchmarks/results/lid-deadline.json")).unwrap();
        let r = &record["receipt"];
        let pins = Pins {
            worker_sha256: r["workerSha256"].as_str().unwrap().into(),
            pack_sha256: r["packSha256"].as_str().unwrap().into(),
            profiles_sha256: r["profilesSha256"].as_str().unwrap().into(),
        };
        let state = &record["snapshot"];
        verified(state, &pins, |role| {
            assert_eq!(role, "receipt");
            Ok(serde_json::to_vec(r)?)
        })
        .unwrap();
        assert!(verified(state, &pins, |_| Ok(vec![])).is_err());
    }

    #[test]
    fn altered_artifacts_and_wrong_jobs_fail_verification() {
        let pins = Pins { worker_sha256: "w".into(), pack_sha256: "p".into(), profiles_sha256: "s".into() };
        let mut job = json!({"v":1,"authority":"shop","key":"a","jobId":"id","execution":1,
                            "manifestSha256":"hash","state":"succeeded","code":"ok"});
        let mut receipt = job.clone();
        receipt.as_object_mut().unwrap().extend(json!(pins).as_object().unwrap().clone());
        receipt["artifacts"] = json!(
            ["report", "sliced_package"]
                .map(|role| json!({"role":role,"bytes":role.len(),"sha256":sha256(role.as_bytes())}))
        );
        let raw = serde_json::to_vec(&receipt).unwrap();
        job["receiptSha256"] = json!(sha256(&raw));
        let check = |j: &Value, corrupt: &str| {
            verified(j, &pins, |role| {
                Ok(if role == corrupt {
                    vec![0]
                } else if role == "receipt" {
                    raw.clone()
                } else {
                    role.as_bytes().to_vec()
                })
            })
        };
        assert!(check(&job, "").is_ok());
        for role in ["receipt", "report", "sliced_package"] {
            assert!(check(&job, role).is_err());
        }
        job["key"] = json!("b");
        assert!(check(&job, "").is_err());
    }
}
