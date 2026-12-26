use crate::{
    Result,
    protocol::{Reply, SLICE},
};
use serde_json::Value;
use std::os::unix::net::UnixStream;
use std::path::Path;

pub fn call(home: &Path, authority: Option<&str>, op: &str, body: Value, data: Vec<u8>) -> Result<Reply> {
    hiram_runtime::client::call(SLICE, home, authority, op, body, data)
}

pub(crate) fn exchange(
    s: &mut UnixStream,
    persistent: bool,
    authority: Option<&str>,
    op: &str,
    body: Value,
    data: Vec<u8>,
) -> Result<Reply> {
    hiram_runtime::client::exchange(SLICE, s, persistent, authority, op, body, data)
}

#[test]
fn v1_reply_checks_id_and_frame_length() {
    let reply = include_bytes!("../spec/v1/queued.json");
    let bytes = [&(reply.len() as u32).to_be_bytes()[..], reply].concat();
    let read =
        |mut b: &[u8], id: &str| hiram_runtime::client::receive(SLICE, &mut b, id, "submit", &Value::Null);
    let frame = read(&bytes, "call-1").unwrap().0;
    assert_eq!(frame["body"]["manifestSha256"], crate::sha256(include_bytes!("../spec/v1/manifest.json")));
    assert!(read(&bytes, "wrong").is_err());
    assert!(read(&bytes[..1], "call-1").is_err());
    assert!(read(&bytes[..bytes.len() - 1], "call-1").is_err());
}
