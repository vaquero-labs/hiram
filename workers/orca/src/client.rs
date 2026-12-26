use crate::platform::{random_id, same_user};
use crate::protocol::*;
use crate::{Result, sha256};
use serde_json::{Value, json};
use std::io::Read;
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

pub fn call(home: &Path, authority: Option<&str>, op: &str, body: Value, data: Vec<u8>)
    -> Result<Reply> {
    if authority.is_none() && op != "capabilities" { return Err("authority_required"); }
    let mut s = UnixStream::connect(home.join("run/worker.sock")).map_err(|_| "unavailable")?;
    if !same_user(&s) { return Err("unauthorized"); }
    exchange(&mut s, false, authority, op, body, data)
}

// A private socket pair can also back a child's stdin/stdout. Only named
// socket connections have an EOF boundary after each request and reply.
pub(crate) fn exchange(s: &mut UnixStream, persistent: bool, authority: Option<&str>,
                       op: &str, body: Value, data: Vec<u8>) -> Result<Reply> {
    let id = random_id()?;
    let request = json!({"v":1,"id":id,"authority":authority,"op":op,"body":body});
    let timeout = Some(Duration::from_secs(15));
    s.set_read_timeout(timeout).and_then(|_| s.set_write_timeout(timeout))
        .and_then(|_| write_frame(s, Reply(request, data))).map_err(|_| "unavailable")?;
    if !persistent { s.shutdown(Shutdown::Write).map_err(|_| "unavailable")?; }
    let reply = receive(s, &id, op, &body)?;
    if !persistent && !matches!(s.read(&mut [0]), Ok(0)) { return Err("bad_frame"); }
    Ok(reply)
}

fn receive(s: &mut impl Read, id: &str, op: &str, body: &Value) -> Result<Reply> {
    let response: Value = serde_json::from_slice(&read_header(s)?).map_err(|_| "bad_frame")?;
    if response["v"] != 1 || response["id"] != id { return Err("bad_frame"); }
    let mut bytes = Vec::new();
    if response["ok"] == true && op == "get" {
        let desc = &response["body"];
        let count = desc["bytes"].as_u64().ok_or("bad_frame")?;
        if count == 0 || count > MAX_OUTPUT as u64 || desc["role"] != body["role"] ||
            (body["role"] == "receipt" && desc["sha256"] != body["receiptSha256"]) {
            return Err("bad_frame");
        }
        bytes.resize(count as usize, 0);
        s.read_exact(&mut bytes).map_err(|_| "unavailable")?;
        if sha256(&bytes) != desc["sha256"] { return Err("digest_mismatch"); }
    }
    Ok(Reply(response, bytes))
}

#[test]
fn v1_reply_checks_id_and_frame_length() {
    let reply = include_bytes!("../spec/v1/queued.json");
    let bytes = [&(reply.len() as u32).to_be_bytes()[..], reply].concat();
    let read = |mut b: &[u8], id: &str| receive(&mut b, id, "submit", &Value::Null);
    let frame = read(&bytes, "call-1").unwrap().0;
    assert_eq!(frame["body"]["manifestSha256"], sha256(include_bytes!("../spec/v1/manifest.json")));
    assert!(read(&bytes, "wrong").is_err());
    assert!(read(&bytes[..1], "call-1").is_err());
    assert!(read(&bytes[..bytes.len()-1], "call-1").is_err());
}
