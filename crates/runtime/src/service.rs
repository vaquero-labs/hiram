use crate::Result;
use crate::journal::Adapter;
use crate::journal::{Journal, private_dir};
use crate::platform::same_user;
use crate::protocol::*;
use serde_json::{Value, json};
use std::fs;
use std::io::{self, BufRead, Read, Write};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

type Call = (Op, mpsc::SyncSender<Result<Reply>>);
const IO_LIMIT: Duration = Duration::from_secs(10);
const READ_IDLE: Duration = Duration::from_secs(3);
const READ_INTERVAL: Duration = Duration::from_millis(200);

struct Timed<'a>(&'a mut UnixStream, Instant);
impl Read for Timed<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        // A macOS Unix socket can time out just as the peer half-closes,
        // then report EOF on the next read. Recheck within both deadlines.
        // Only an actual EOF completes the request, never an idle timeout.
        let deadline = (self.1 + IO_LIMIT).min(Instant::now() + READ_IDLE);
        while Instant::now() < deadline {
            match self.0.read(buf) {
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                result => return result,
            }
        }
        Err(io::ErrorKind::TimedOut.into())
    }
}

fn dispatch(op: Op, calls: &mpsc::SyncSender<Call>) -> Result<Reply> {
    let (tx, rx) = mpsc::sync_channel(1);
    calls.try_send((op, tx)).map_err(|_| "busy")?;
    rx.recv_timeout(IO_LIMIT).map_err(|_| "unavailable")?
}

fn connection(
    wire: Wire,
    mut stream: UnixStream,
    authority: &str,
    calls: &mpsc::SyncSender<Call>,
    mem: &MemoryBudget,
) {
    if !same_user(&stream)
        || stream.set_read_timeout(Some(READ_INTERVAL)).is_err()
        || stream.set_write_timeout(Some(IO_LIMIT)).is_err()
    {
        return;
    }
    let mut id = String::from("invalid");
    let outcome = wire
        .read_request_bounded(&mut Timed(&mut stream, Instant::now()), authority, &mut id, Some(mem))
        .and_then(|(op, _guard)| dispatch(op, calls));
    let _ = write_frame(&mut stream, response(&id, outcome));
}

// One embedding process owns both pipes. Bytes after a complete frame
// start the next request. On a malformed frame we cannot resynchronize.
fn stdio(
    wire: Wire,
    mut input: impl BufRead,
    mut out: impl Write,
    authority: &str,
    calls: &mpsc::SyncSender<Call>,
    mem: &MemoryBudget,
) -> io::Result<()> {
    while !input.fill_buf()?.is_empty() {
        let mut id = String::from("invalid");
        let op = wire.read_message_bounded(&mut input, authority, &mut id, Some(mem));
        let malformed = op.is_err();
        let outcome = op.and_then(|(op, _guard)| dispatch(op, calls));
        write_frame(&mut out, response(&id, outcome))?;
        out.flush()?;
        if malformed {
            break;
        }
    }
    Ok(())
}

fn listen(
    wire: Wire,
    path: &Path,
    authority: String,
    calls: mpsc::SyncSender<Call>,
    mem: Arc<MemoryBudget>,
) -> Result<()> {
    private_dir(path.parent().ok_or("bad_socket")?)?;
    if let Ok(meta) = path.symlink_metadata() {
        if !meta.file_type().is_socket() || UnixStream::connect(path).is_ok() {
            return Err("socket_in_use");
        }
        fs::remove_file(path).map_err(|_| "bad_socket")?;
    }
    let listener = UnixListener::bind(path).map_err(|_| "socket_unavailable")?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|_| "bad_socket")?;
    let (tx, rx) = mpsc::sync_channel(16);
    let queue = Arc::new(Mutex::new(rx));
    for _ in 0..6 {
        let queue = queue.clone();
        let calls = calls.clone();
        let authority = authority.clone();
        let mem = mem.clone();
        thread::spawn(move || {
            loop {
                let stream = queue.lock().unwrap().recv();
                let Ok(stream) = stream else {
                    break;
                };
                connection(wire, stream, &authority, &calls, &mem);
            }
        });
    }
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let _ = tx.try_send(stream);
        }
    });
    Ok(())
}

pub trait Executor<A: Adapter>: Clone + Send + 'static {
    fn pins(&self) -> &A::Pins;
    fn run(
        &self,
        inputs: Vec<Vec<u8>>,
        manifest: A::Manifest,
        timeout: u64,
        cancel: &AtomicBool,
        lock: fs::File,
    ) -> Result<A::Outputs>;
    fn blocks_queue(code: &str) -> bool;
}

pub fn serve<A: Adapter, E: Executor<A>>(
    db: &Journal<A>,
    engine: Option<E>,
    capabilities: Value,
    workers: usize,
    timeout: u64,
    socket: Option<std::path::PathBuf>,
) -> Result<()> {
    let wire = A::WIRE;
    let mem = Arc::new(MemoryBudget::new(A::IN_FLIGHT_MEMORY.max(MAX_HEADER)));
    let (tx, rx) = mpsc::sync_channel(16);
    if let Some(path) = socket {
        listen(wire, &path, db.authority.clone(), tx, mem)?;
    } else {
        let authority = db.authority.clone();
        thread::spawn(move || {
            let _ = stdio(wire, io::stdin().lock(), io::stdout().lock(), &authority, &tx, &mem);
        });
    }
    eprintln!("{capabilities}");
    supervise(db, engine.as_ref(), capabilities, workers, timeout, rx)
}

fn supervise<A: Adapter, E: Executor<A>>(
    db: &Journal<A>,
    mut engine: Option<&E>,
    mut caps: Value,
    workers: usize,
    timeout: u64,
    calls: mpsc::Receiver<Call>,
) -> Result<()> {
    let mut active: Vec<(String, String, Arc<AtomicBool>)> = Vec::new();
    let (send, results) = mpsc::sync_channel::<(String, Result<A::Outputs>)>(workers);
    let mut collected = Instant::now();
    let mut gc_backlog = false;
    let mut schedule = true;
    let mut draining = false;
    loop {
        while let Ok((index, output)) = results.try_recv() {
            let pos = active.iter().position(|(_, t, _)| *t == index).ok_or("stale_execution")?;
            let (key, token, _) = active.swap_remove(pos);
            // Stop dispatch on launch failure or an unexpected signal. A broken
            // installation must not consume the rest of the queue.
            if let Err(code) = &output
                && E::blocks_queue(code)
            {
                engine = None;
                caps["ready"] = json!(false);
                caps["blocked"] = json!(code);
                eprintln!("dispatch stopped ({code}), check the engine and restart the worker");
            }
            db.finish(&key, &token, output)?;
            schedule = true;
        }
        if gc_backlog || collected.elapsed() > Duration::from_secs(60) {
            let drained = db.collect_batch(64)?;
            gc_backlog = drained >= 64;
            collected = Instant::now();
        }
        if let Some(engine) = engine.filter(|_| schedule) {
            schedule = false;
            while active.len() < workers {
                caps["ready"] = json!(true);
                caps["blocked"] = Value::Null;
                let claim = match db.claim(engine.pins()) {
                    Ok(Some(c)) => c,
                    Ok(None) => break,
                    Err(code) => {
                        caps["ready"] = json!(false);
                        caps["blocked"] = json!(code);
                        eprintln!("queue blocked ({code})");
                        break;
                    }
                };
                let lock = db.lock.try_clone().map_err(|_| "spool_locked")?;
                let cancel = Arc::new(AtomicBool::new(false));
                active.push((claim.key, claim.token.clone(), cancel.clone()));
                let tx = send.clone();
                let executor = engine.clone();
                thread::spawn(move || {
                    let output = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        executor.run(claim.inputs, claim.manifest, timeout, &cancel, lock)
                    }))
                    .unwrap_or(Err("engine_failed"));
                    let _ = tx.send((claim.token, output));
                });
            }
        }
        if draining {
            if active.is_empty() {
                return Ok(());
            }
            thread::sleep(Duration::from_millis(40));
            continue;
        }
        let wait = if gc_backlog { Duration::from_millis(2) } else { Duration::from_millis(40) };
        let mut handle_call = |op: Op, tx: mpsc::SyncSender<Result<Reply>>| -> Result<()> {
            let cancel = matches!(op, Op::Cancel(..));
            schedule |= cancel || matches!(op, Op::Submit(..));
            let admission = engine.filter(|_| caps["ready"] == true).map(|e| e.pins());
            let outcome = db.handle(op, admission, &caps);
            if cancel && outcome.is_ok() {
                for (key, _, flag) in &active {
                    if db.cancelling(key)? {
                        flag.store(true, Ordering::Release);
                    }
                }
            }
            let _ = tx.send(outcome);
            Ok(())
        };
        match calls.recv_timeout(wait) {
            Ok((op, tx)) => {
                handle_call(op, tx)?;
                // When draining a GC backlog, service any immediately queued lookups/calls
                // before the next 64-job collection batch.
                if gc_backlog {
                    for _ in 0..16 {
                        match calls.try_recv() {
                            Ok((op, tx)) => handle_call(op, tx)?,
                            Err(mpsc::TryRecvError::Empty) => break,
                            Err(mpsc::TryRecvError::Disconnected) => {
                                draining = true;
                                break;
                            }
                        }
                    }
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => (),
            Err(_) => draining = true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const TEST: Wire = Wire { uploads: &[], roles: &[], output: 0 };

    #[test]
    fn socket_requires_eof_even_after_a_read_timeout() {
        for trailing in [false, true] {
            let (mut peer, mut server) = UnixStream::pair().unwrap();
            server.set_read_timeout(Some(Duration::from_millis(5))).unwrap();
            let msg = json!({"v":1,"id":"one","authority":"test","op":"capabilities","body":{}});
            write_frame(&mut peer, msg.into()).unwrap();
            let writer = thread::spawn(move || {
                thread::sleep(Duration::from_millis(40));
                if trailing {
                    peer.write_all(b"x").unwrap();
                }
                peer.shutdown(std::net::Shutdown::Write).unwrap();
            });
            let mut input = Timed(&mut server, Instant::now());
            let result = TEST.read_request(&mut input, "test", &mut String::new());
            writer.join().unwrap();
            if trailing {
                assert!(matches!(result, Err("bad_frame")));
            } else {
                assert!(matches!(result, Ok(Op::Capabilities)));
            }
        }
    }

    #[test]
    fn socket_deadline_does_not_restart_at_the_frame_boundary() {
        let (_peer, mut server) = UnixStream::pair().unwrap();
        server.set_read_timeout(Some(READ_INTERVAL)).unwrap();
        let mut input = Timed(&mut server, Instant::now() - IO_LIMIT);
        assert_eq!(input.read(&mut [0]).unwrap_err().kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn socket_pair_uses_the_v1_codec() {
        let (mut peer, server) = UnixStream::pair().unwrap();
        let (tx, rx) = mpsc::sync_channel(1);
        let mem = Arc::new(MemoryBudget::new(MAX_HEADER));
        let mem_c = mem.clone();
        let worker = thread::spawn(move || connection(TEST, server, "test", &tx, &mem_c));
        let msg = json!({"v":1,"id":"one","authority":"test","op":"lookup","body":{"key":"lost"}});
        write_frame(&mut peer, msg.into()).unwrap();
        peer.shutdown(std::net::Shutdown::Write).unwrap();
        let (op, reply) = rx.recv_timeout(Duration::from_secs(1)).unwrap();
        assert!(matches!(op, Op::Lookup(k) if k == "lost"));
        reply.send(Err("unknown_key")).unwrap();
        let frame: Value = serde_json::from_slice(&read_header(&mut peer).unwrap()).unwrap();
        assert_eq!(frame["error"]["code"], "unknown_key");
        worker.join().unwrap();
        assert_eq!(mem.used(), 0);
    }

    #[test]
    fn memory_budget_blocks_oversized_inflight_put_before_allocation() {
        let wire = Wire { uploads: &[("blob", 1024)], roles: &[], output: 0 };
        let budget = MemoryBudget::new(8);
        let _held = budget.reserve(6).unwrap();
        let header = json!({"v":1,"id":"m1","authority":"test","op":"put",
            "body":{"kind":"blob","sha256":crate::sha256(b"abcd"),"bytes":4}}).to_string();
        let frame = [&(header.len() as u32).to_be_bytes()[..], header.as_bytes(), b"abcd"].concat();
        assert_eq!(
            wire.read_request_bounded(&mut frame.as_slice(), "test", &mut String::new(), Some(&budget)).err(),
            Some("storage_pressure")
        );
        drop(_held);
        assert_eq!(budget.used(), 0);
        assert!(wire.read_request_bounded(&mut frame.as_slice(), "test", &mut String::new(), Some(&budget)).is_ok());
        assert_eq!(budget.used(), 0);
    }
}
