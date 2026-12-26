//! Nearest-rank timings and process-tree sampling for private benchmark workers.
use super::Result;
use serde_json::{Value, json};
use std::fmt::Write;
use std::sync::mpsc;
use std::time::{Duration, Instant};

pub(super) const BASELINE: &str = include_str!("../../benchmarks/results/m3-pro-examples.json");

pub(super) fn show(bytes: &[u8]) -> Result<()> {
    println!("{}", table(&serde_json::from_slice(bytes)?)?);
    Ok(())
}

pub(super) fn round(n: f64, scale: f64) -> f64 {
    (n * scale).round() / scale
}

pub(super) fn ms(start: Instant) -> f64 {
    start.elapsed().as_secs_f64() * 1000.
}

pub(super) fn summary(values: &[f64]) -> Value {
    let mut samples = values.to_vec();
    samples.sort_by(f64::total_cmp);
    let n = samples.len();
    let pct = |p: usize| round(samples[(p * n - 1) / 100], 1000.);
    json!({"n":n,"p50":pct(50),"p95":pct(95),"p99":pct(99),"maximum":pct(100)})
}

fn grouped(n: f64) -> String {
    let s = format!("{n:.0}");
    let mut result = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            result.push(',');
        }
        result.push(c);
    }
    result
}

pub(super) fn table(report: &Value) -> Result<String> {
    let bad = "Invalid benchmark report";
    let label = report["hardware"].as_str().or(report["arch"].as_str()).ok_or(bad)?;
    let names = report["fixtures"].as_object().ok_or(bad)?.keys().cloned().collect::<Vec<_>>().join(", ");
    let mut out = format!(
        "{label} · {names} · upload to verified ACK\n\
        Slots  Jobs  Jobs/min      p50       p99   Peak RSS  Recovered  Rechecked"
    );
    let mut small = false;
    for run in report["runs"].as_array().filter(|a| !a.is_empty()).ok_or(bad)? {
        let times: Vec<f64> = serde_json::from_value(run["jobMs"].clone())?;
        if times.is_empty() || run["jobs"] != times.len() || times.iter().any(|&n| n < 0.) {
            return Err("Incomplete job timings".into());
        }
        let stats = summary(&times);
        let rss = run["memory"]["peakTreeBytes"]
            .as_f64()
            .map(|v| format!("{} MiB", grouped(v / 1048576.)))
            .unwrap_or_else(|| "n/a".into());
        small |= times.len() < 100;
        write!(
            out,
            "\n{:5} {:5} {:9.2} {:>5} ms {:>6} ms {:>10} {:10} {:10}",
            run["workers"].as_u64().ok_or(bad)?,
            times.len(),
            run["jobsPerMinute"].as_f64().ok_or(bad)?,
            grouped(stats["p50"].as_f64().ok_or(bad)?),
            grouped(stats["p99"].as_f64().ok_or(bad)?),
            rss,
            run["recovery"].as_array().ok_or(bad)?.len(),
            run["reverifiedAfterRestart"].as_u64().ok_or(bad)?
        )?;
    }
    if small {
        out += "\nBelow 100 jobs, nearest-rank p99 equals the slowest observed job.";
    }
    Ok(out)
}

pub(super) fn cpu() -> Result<f64> {
    let mut usage = std::mem::MaybeUninit::uninit();
    // SAFETY: getrusage initializes the entire structure on success.
    let usage = unsafe {
        if libc::getrusage(libc::RUSAGE_CHILDREN, usage.as_mut_ptr()) != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        usage.assume_init()
    };
    let seconds = |v: libc::timeval| v.tv_sec as f64 + v.tv_usec as f64 / 1e6;
    Ok(seconds(usage.ru_utime) + seconds(usage.ru_stime))
}

pub(super) fn physical_bytes() -> Option<u64> {
    // SAFETY: sysconf takes only scalar selectors.
    let (pages, size) = unsafe { (libc::sysconf(libc::_SC_PHYS_PAGES), libc::sysconf(libc::_SC_PAGESIZE)) };
    (pages > 0 && size > 0).then(|| pages as u64 * size as u64)
}

#[cfg(target_os = "macos")]
pub(super) fn version() -> Result<String> {
    let mut buf = [0u8; 128];
    let mut size = buf.len();
    // SAFETY: the output length is initialized to the actual buffer size.
    let rc = unsafe {
        libc::sysctlbyname(
            c"kern.osproductversion".as_ptr(),
            buf.as_mut_ptr().cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(std::ffi::CStr::from_bytes_until_nul(&buf)?.to_str()?.to_owned())
}

#[cfg(target_os = "linux")]
pub(super) fn version() -> Result<String> {
    Ok(std::fs::read_to_string("/proc/sys/kernel/osrelease")?.trim().to_owned())
}

#[cfg(target_os = "macos")]
fn process(pid: u32) -> Option<(u64, Vec<u32>)> {
    let mut task = std::mem::MaybeUninit::<libc::proc_taskinfo>::uninit();
    let size = size_of::<libc::proc_taskinfo>() as i32;
    let mut children = [0u32; 128];
    // SAFETY: both buffers match the requested structures and byte counts.
    // Only read a complete task record and the returned number of child PIDs.
    unsafe {
        if libc::proc_pidinfo(pid as i32, libc::PROC_PIDTASKINFO, 0, task.as_mut_ptr().cast(), size) != size {
            return None;
        }
        let count =
            libc::proc_listchildpids(pid as i32, children.as_mut_ptr().cast(), size_of_val(&children) as i32);
        let n = (count.max(0) as usize).min(children.len());
        Some((task.assume_init().pti_resident_size, children[..n].to_vec()))
    }
}

#[cfg(target_os = "linux")]
fn process(pid: u32) -> Option<(u64, Vec<u32>)> {
    use std::fs;
    let root = std::path::PathBuf::from(format!("/proc/{pid}"));
    let pages: u64 = fs::read_to_string(root.join("statm")).ok()?.split_whitespace().nth(1)?.parse().ok()?;
    let mut children = std::collections::HashSet::new();
    for task in root.join("task").read_dir().ok()?.flatten() {
        if let Ok(pids) = fs::read_to_string(task.path().join("children")) {
            children.extend(pids.split_whitespace().filter_map(|s| s.parse::<u32>().ok()));
        }
    }
    // SAFETY: sysconf takes a scalar selector.
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    Some((pages * u64::try_from(page_size).ok()?, children.into_iter().collect()))
}

pub(super) fn idle(pid: u32) -> Option<u64> {
    process(pid).map(|v| v.0)
}

fn tree(pid: u32) -> u64 {
    process(pid).map_or(0, |(rss, children)| rss + children.into_iter().map(tree).sum::<u64>())
}

pub(super) fn sample<T>(pid: u32, run: impl FnOnce() -> Result<T>) -> Result<(T, Value)> {
    std::thread::scope(|scope| {
        let (tx, rx) = mpsc::channel::<()>();
        let sampler = scope.spawn(move || {
            let (mut peak, mut engine, mut count) = (0, 0, 0);
            loop {
                if let Some((rss, children)) = process(pid) {
                    let bytes = children.into_iter().map(tree).sum::<u64>();
                    peak = peak.max(rss + bytes);
                    engine = engine.max(bytes);
                    count += 1;
                }
                if !matches!(rx.recv_timeout(Duration::from_millis(20)), Err(mpsc::RecvTimeoutError::Timeout))
                {
                    break;
                }
            }
            json!({"samples":count,"peakTreeBytes":(engine > 0).then_some(peak),
                   "peakChildrenBytes":(engine > 0).then_some(engine)})
        });
        let results = run();
        drop(tx);
        Ok((results?, sampler.join().map_err(|_| "Sampler failed")?))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nearest_rank_and_archived_chart() {
        assert_eq!(summary(&[5., 1., 9., 1.]), json!({"n":4,"p50":1.,"p95":9.,"p99":9.,"maximum":9.}));
        for n in [100, 101] {
            let values: Vec<_> = (1..=n).rev().map(f64::from).collect();
            assert_eq!(summary(&values)["p99"], (n - 1) as f64);
        }
        let mut report: Value = serde_json::from_str(BASELINE).unwrap();
        let svg = roxmltree::Document::parse(include_str!("../../benchmarks/throughput.svg")).unwrap();
        let rows: Vec<_> = svg.descendants().filter(|n| n.has_tag_name("g")).collect();
        let text = table(&report).unwrap();
        let runs = report["runs"].as_array().unwrap();
        assert_eq!(rows.len(), runs.len());
        for (row, run) in rows.into_iter().zip(runs) {
            let values: Vec<f64> = serde_json::from_value(run["jobMs"].clone()).unwrap();
            let stats = summary(&values);
            assert_eq!(stats, run["latencyMs"]["endToEnd"]);
            let cells: Vec<_> =
                row.children().filter(|n| n.has_tag_name("text")).map(|n| n.text().unwrap()).collect();
            let ms = |k: &str| format!("{} ms", grouped(stats[k].as_f64().unwrap()));
            assert_eq!(
                cells,
                [
                    run["workers"].to_string(),
                    grouped(run["jobsPerMinute"].as_f64().unwrap()),
                    ms("p50"),
                    ms("p99"),
                    format!("{} MiB", grouped(run["memory"]["peakTreeBytes"].as_f64().unwrap() / 1048576.))
                ]
            );
            assert!(text.contains(&ms("p50")) && text.contains(&ms("p99")));
        }
        report["runs"][0]["jobMs"].as_array_mut().unwrap().pop();
        assert!(table(&report).is_err());
    }
}
