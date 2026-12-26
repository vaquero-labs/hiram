//! Bounded, read-only libarchive adapter. No filesystem extraction.
use crate::Result;
use std::collections::HashMap;
use std::ffi::{CStr, c_char, c_int, c_void};

type Ptr = *mut c_void;

#[link(name = "archive")]
unsafe extern "C" {
    fn archive_read_new() -> Ptr;
    fn archive_read_support_format_zip_seekable(reader: Ptr) -> c_int;
    fn archive_read_open_memory(reader: Ptr, bytes: *const u8, n: usize) -> c_int;
    fn archive_read_next_header(reader: Ptr, entry: *mut Ptr) -> c_int;
    fn archive_entry_pathname(entry: Ptr) -> *const c_char;
    fn archive_entry_filetype(entry: Ptr) -> libc::mode_t;
    fn archive_entry_hardlink(entry: Ptr) -> *const c_char;
    fn archive_entry_size(entry: Ptr) -> i64;
    fn archive_read_data(reader: Ptr, buf: *mut u8, n: usize) -> isize;
    fn archive_read_free(reader: Ptr) -> c_int;
}

struct Reader(Ptr);
impl Drop for Reader {
    fn drop(&mut self) {
        // SAFETY: the reader is uniquely owned.
        unsafe { archive_read_free(self.0); }
    }
}

pub fn unpack(bytes: &[u8], limit: usize) -> Result<HashMap<String, Vec<u8>>> {
    read_zip(bytes, limit, false)
}

pub(crate) fn original_names(bytes: &[u8], limit: usize) -> Result<HashMap<String, Vec<u8>>> {
    read_zip(bytes, limit, true)
}

fn read_zip(bytes: &[u8], limit: usize, preserve_case: bool) -> Result<HashMap<String, Vec<u8>>> {
    let err = "invalid_archive";
    let mut files = HashMap::new();
    let mut left = limit;
    // SAFETY: bytes outlives reader. Entry and pathname pointers are checked
    // before use and consumed before the next header. Reads use a fixed buffer.
    unsafe {
        let ptr = archive_read_new();
        if ptr.is_null() { return Err(err); }
        let reader = Reader(ptr);
        if archive_read_support_format_zip_seekable(reader.0) != 0 ||
            archive_read_open_memory(ptr, bytes.as_ptr(), bytes.len()) != 0 {
            return Err(err);
        }
        let mut entry = std::ptr::null_mut();
        for _ in 0..=512 {
            match archive_read_next_header(ptr, &mut entry) {
                1 => return Ok(files),
                0 if !entry.is_null() => (),
                _ => return Err(err),
            }
            let name = archive_entry_pathname(entry);
            if name.is_null() || !archive_entry_hardlink(entry).is_null() { return Err(err); }
            let name = CStr::from_ptr(name).to_str().map_err(|_| err)?;
            if name.len() > 256 || name.contains(['\\', ':']) ||
                name.trim_end_matches('/').split('/').any(|s| matches!(s, "" | "." | "..")) {
                return Err(err);
            }
            match archive_entry_filetype(entry) {
                libc::S_IFDIR => continue,
                libc::S_IFREG => (),
                _ => return Err(err),
            }
            let size = usize::try_from(archive_entry_size(entry)).map_err(|_| err)?;
            left = left.checked_sub(size).ok_or(err)?;
            let mut data = Vec::new();
            let mut buf = [0; 32768];
            loop {
                let n = archive_read_data(ptr, buf.as_mut_ptr(), buf.len());
                if n == 0 { break; }
                if n < 0 || n as usize > size - data.len() { return Err(err); }
                data.extend_from_slice(&buf[..n as usize]);
            }
            let key = if preserve_case { name.to_owned() } else { name.to_lowercase() };
            if data.len() != size || files.insert(key, data).is_some() {
                return Err(err);
            }
        }
        Err(err)
    }
}

#[test]
fn bounded_fixture() {
    let fixture = crate::project::BASELINE;
    assert!(unpack(fixture, 100).is_err());
    assert_eq!(unpack(fixture, 1 << 20).unwrap().len(), 8);
    assert!(unpack(&fixture[..500], 65536).is_err());
    assert!(crate::inspect::report(fixture, b"", fixture, 0).is_err());
}
