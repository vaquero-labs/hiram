//! Pure-Rust, zero-unsafe, strictly bounded ZIP/3MF reader and isolated validator boundary.
//! No C FFI (`libarchive`), no filesystem extraction, no overlapping-extent or expansion bombs.
use crate::{Result, platform};
use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

pub const MAX_ENTRIES: usize = 512;
pub const MAX_NAME_LEN: usize = 256;
const MAX_COMMENT_LEN: usize = 65_535;

const SIG_LFH: [u8; 4] = *b"PK\x03\x04";
const SIG_CDH: [u8; 4] = *b"PK\x01\x02";
const SIG_EOCD: [u8; 4] = *b"PK\x05\x06";
const SIG_DD: [u8; 4] = *b"PK\x07\x08";
const SIG_ZIP64_EOCD: [u8; 4] = *b"PK\x06\x06";
const SIG_ZIP64_LOCATOR: [u8; 4] = *b"PK\x06\x07";

const FLAG_ENCRYPTED: u16 = 1 << 0;
const FLAG_DATA_DESCRIPTOR: u16 = 1 << 3;
const FLAG_STRONG_ENCRYPTED: u16 = 1 << 6;
const FLAG_MASK_CRITICAL: u16 = FLAG_ENCRYPTED | FLAG_DATA_DESCRIPTOR | FLAG_STRONG_ENCRYPTED;

const METHOD_STORED: u16 = 0;
const METHOD_DEFLATE: u16 = 8;

const UNIX_FILETYPE_MASK: u32 = 0o170000;
const UNIX_S_IFDIR: u32 = 0o040000;
const UNIX_S_IFREG: u32 = 0o100000;
const UNIX_S_IFLNK: u32 = 0o120000;
const DOS_ATTR_DIR: u32 = 0x10;

pub fn unpack(bytes: &[u8], limit: usize) -> Result<HashMap<String, Vec<u8>>> {
    read_zip(bytes, limit, false)
}

pub fn original_names(bytes: &[u8], limit: usize) -> Result<HashMap<String, Vec<u8>>> {
    read_zip(bytes, limit, true)
}

/// Execute `unpack` inside a panic-catching fail-closed boundary.
pub fn unpack_isolated(bytes: &[u8], limit: usize) -> Result<HashMap<String, Vec<u8>>> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unpack(bytes, limit)))
        .unwrap_or(Err("invalid_archive"))
}

/// Configurable subprocess boundary for running an external/helper validator child
/// with `env_clear()`, bounded stdout/wall timeout, `RLIMIT_CORE=0`, and process-group kill.
#[derive(Clone, Debug)]
pub struct SubprocessBoundary {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub timeout_secs: u64,
    pub max_stdout: usize,
    pub max_cpu_secs: u64,
}

impl SubprocessBoundary {
    pub fn new(program: impl Into<PathBuf>, args: Vec<String>) -> Self {
        Self {
            program: program.into(),
            args,
            timeout_secs: 15,
            max_stdout: 1 << 20,
            max_cpu_secs: 15,
        }
    }

    /// Pipe `stdin_bytes` to an isolated child validator and return bounded stdout bytes.
    /// Any crash, signal termination, timeout, non-zero exit, or output overflow returns
    /// `Err("validator_failed")` without harming the calling supervisor.
    pub fn run(&self, stdin_bytes: &[u8]) -> Result<Vec<u8>> {
        let mut cmd = Command::new(&self.program);
        cmd.args(&self.args)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("TZ", "UTC")
            .env("LC_ALL", "C")
            .stdin(Stdio::piped())
            .stderr(Stdio::null());
        let limits = platform::ProcessLimits {
            max_file_bytes: 1 << 20,
            max_cpu_secs: self.max_cpu_secs,
        };
        platform::prepare_bounded(&mut cmd, None, limits);
        cmd.stdout(Stdio::piped());
        let mut child = cmd.spawn().map_err(|_| "validator_failed")?;
        let pid = child.id();
        let mut stdin = child.stdin.take().ok_or("validator_failed")?;
        let stdout = child.stdout.take().ok_or("validator_failed")?;
        let max_out = self.max_stdout;
        let reader = std::thread::spawn(move || {
            use std::io::Read;
            let mut buf = Vec::new();
            let _ = stdout.take((max_out + 1) as u64).read_to_end(&mut buf);
            buf
        });
        let payload = stdin_bytes.to_vec();
        let writer = std::thread::spawn(move || {
            let _ = stdin.write_all(&payload);
            drop(stdin);
        });
        let deadline = std::time::Instant::now()
            + std::time::Duration::from_secs(self.timeout_secs.max(1));
        let status = loop {
            if std::time::Instant::now() >= deadline {
                platform::kill_group(pid);
                let _ = child.wait();
                let _ = writer.join();
                let _ = reader.join();
                return Err("validator_failed");
            }
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => std::thread::sleep(std::time::Duration::from_millis(5)),
                Err(_) => {
                    platform::kill_group(pid);
                    let _ = child.wait();
                    let _ = writer.join();
                    let _ = reader.join();
                    return Err("validator_failed");
                }
            }
        };
        // Note: `child` is already reaped above; never call kill_group(pid) post-reap
        // to avoid signaling a recycled PID.
        let _ = writer.join();
        let out = reader.join().map_err(|_| "validator_failed")?;
        if !status.success() || out.len() > self.max_stdout {
            return Err("validator_failed");
        }
        Ok(out)
    }
}

fn read_u16(bytes: &[u8], off: usize) -> Result<u16> {
    let slice = bytes.get(off..off + 2).ok_or("invalid_archive")?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32(bytes: &[u8], off: usize) -> Result<u32> {
    let slice = bytes.get(off..off + 4).ok_or("invalid_archive")?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64(bytes: &[u8], off: usize) -> Result<u64> {
    let slice = bytes.get(off..off + 8).ok_or("invalid_archive")?;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

pub(crate) fn crc32(data: &[u8]) -> u32 {
    const TABLE: [u32; 256] = {
        let mut table = [0u32; 256];
        let mut n = 0usize;
        while n < 256 {
            let mut c = n as u32;
            let mut i = 0;
            while i < 8 {
                c = (c >> 1) ^ if c & 1 != 0 { 0xedb8_8320 } else { 0 };
                i += 1;
            }
            table[n] = c;
            n += 1;
        }
        table
    };
    let mut crc = !0u32;
    for &b in data {
        crc = TABLE[(crc as u8 ^ b) as usize] ^ (crc >> 8);
    }
    !crc
}

/// Pure-Rust RFC 1321 MD5 hex digest, strictly for checking OrcaSlicer's
/// `Metadata/plate_1.gcode.md5` sidecar against `Metadata/plate_1.gcode`.
/// All cryptographic provenance and content identity uses SHA-256.
pub(crate) fn md5_hex(data: &[u8]) -> String {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
        5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
        4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
        6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
        0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
        0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
        0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
        0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
        0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
        0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
    ];
    let mut a0 = 0x6745_2301u32;
    let mut b0 = 0xefcd_ab89u32;
    let mut c0 = 0x98ba_dcfeu32;
    let mut d0 = 0x1032_5476u32;
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut process = |chunk: &[u8; 64]| {
        let mut m = [0u32; 16];
        for i in 0..16 {
            m[i] = u32::from_le_bytes([
                chunk[4 * i],
                chunk[4 * i + 1],
                chunk[4 * i + 2],
                chunk[4 * i + 3],
            ]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let temp = d;
            d = c;
            c = b;
            let sum = a.wrapping_add(f).wrapping_add(K[i]).wrapping_add(m[g]);
            b = b.wrapping_add(sum.rotate_left(S[i]));
            a = temp;
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    };
    let mut chunks = data.chunks_exact(64);
    for chunk in &mut chunks {
        process(chunk.try_into().unwrap());
    }
    let rem = chunks.remainder();
    let mut pad = [0u8; 128];
    pad[..rem.len()].copy_from_slice(rem);
    pad[rem.len()] = 0x80;
    let total_pad = if rem.len() < 56 { 64 } else { 128 };
    pad[total_pad - 8..total_pad].copy_from_slice(&bit_len.to_le_bytes());
    process(pad[..64].try_into().unwrap());
    if total_pad == 128 {
        process(pad[64..128].try_into().unwrap());
    }
    let mut out = String::with_capacity(32);
    for word in [a0, b0, c0, d0] {
        for byte in word.to_le_bytes() {
            use std::fmt::Write;
            let _ = write!(&mut out, "{byte:02x}");
        }
    }
    out
}

struct Eocd {
    entries: usize,
    cd_size: usize,
    cd_offset: usize,
    cd_end_bound: usize,
}

fn find_eocd(bytes: &[u8]) -> Result<Eocd> {
    let err = "invalid_archive";
    if bytes.len() < 22 {
        return Err(err);
    }
    let min_pos = bytes.len().saturating_sub(22 + MAX_COMMENT_LEN);
    let mut eocd_pos = None;
    for pos in (min_pos..=bytes.len() - 22).rev() {
        if bytes[pos..pos + 4] == SIG_EOCD {
            let comment_len = usize::from(read_u16(bytes, pos + 20)?);
            if pos + 22 + comment_len == bytes.len() {
                eocd_pos = Some(pos);
                break;
            }
        }
    }
    let pos = eocd_pos.ok_or(err)?;
    let disk_num = read_u16(bytes, pos + 4)?;
    let cd_disk = read_u16(bytes, pos + 6)?;
    let disk_entries = read_u16(bytes, pos + 8)?;
    let total_entries = read_u16(bytes, pos + 10)?;
    let cd_size = read_u32(bytes, pos + 12)?;
    let cd_offset = read_u32(bytes, pos + 16)?;

    let needs_zip64 = disk_num == 0xFFFF
        || cd_disk == 0xFFFF
        || disk_entries == 0xFFFF
        || total_entries == 0xFFFF
        || cd_size == 0xFFFF_FFFF
        || cd_offset == 0xFFFF_FFFF;

    if needs_zip64 {
        // Bounded Zip64 locator sits immediately before EOCD (20 bytes).
        let loc_pos = pos.checked_sub(20).ok_or(err)?;
        if bytes.get(loc_pos..loc_pos + 4) != Some(&SIG_ZIP64_LOCATOR) {
            return Err(err);
        }
        let loc_disk = read_u32(bytes, loc_pos + 4)?;
        let z64_off = usize::try_from(read_u64(bytes, loc_pos + 8)?).map_err(|_| err)?;
        let total_disks = read_u32(bytes, loc_pos + 16)?;
        if loc_disk != 0 || total_disks > 1 || z64_off + 56 > loc_pos {
            return Err(err);
        }
        if bytes.get(z64_off..z64_off + 4) != Some(&SIG_ZIP64_EOCD) {
            return Err(err);
        }
        let z64_rec_size = usize::try_from(read_u64(bytes, z64_off + 4)?).map_err(|_| err)?;
        if z64_rec_size < 44 || z64_off.checked_add(12 + z64_rec_size) != Some(loc_pos) {
            return Err(err);
        }
        let z_disk = read_u32(bytes, z64_off + 16)?;
        let z_cd_disk = read_u32(bytes, z64_off + 20)?;
        let z_disk_entries = read_u64(bytes, z64_off + 24)?;
        let z_total_entries = read_u64(bytes, z64_off + 32)?;
        let z_cd_size = usize::try_from(read_u64(bytes, z64_off + 40)?).map_err(|_| err)?;
        let z_cd_offset = usize::try_from(read_u64(bytes, z64_off + 48)?).map_err(|_| err)?;
        if z_disk != 0 || z_cd_disk != 0 || z_disk_entries != z_total_entries {
            return Err(err);
        }
        let entries = usize::try_from(z_total_entries).map_err(|_| err)?;
        if entries > MAX_ENTRIES || z_cd_offset.checked_add(z_cd_size) != Some(z64_off) {
            return Err(err);
        }
        return Ok(Eocd {
            entries,
            cd_size: z_cd_size,
            cd_offset: z_cd_offset,
            cd_end_bound: z64_off,
        });
    }

    if disk_num != 0 || cd_disk != 0 || disk_entries != total_entries {
        return Err(err);
    }
    let entries = usize::from(total_entries);
    let cd_size = cd_size as usize;
    let cd_offset = cd_offset as usize;
    if entries > MAX_ENTRIES || cd_offset.checked_add(cd_size) != Some(pos) {
        return Err(err);
    }
    Ok(Eocd { entries, cd_size, cd_offset, cd_end_bound: pos })
}

fn parse_zip64_extra(
    extra: &[u8],
    need_usize: bool,
    need_csize: bool,
    need_offset: bool,
) -> Result<(Option<u64>, Option<u64>, Option<u64>)> {
    let err = "invalid_archive";
    let mut off = 0usize;
    while off + 4 <= extra.len() {
        let id = read_u16(extra, off)?;
        let len = usize::from(read_u16(extra, off + 2)?);
        let body = extra.get(off + 4..off + 4 + len).ok_or(err)?;
        if id == 0x0001 {
            let mut cur = 0usize;
            let mut usize_val = None;
            let mut csize_val = None;
            let mut offset_val = None;
            if need_usize {
                usize_val = Some(read_u64(body, cur)?);
                cur += 8;
            }
            if need_csize {
                csize_val = Some(read_u64(body, cur)?);
                cur += 8;
            }
            if need_offset {
                offset_val = Some(read_u64(body, cur)?);
                cur += 8;
            }
            if cur > body.len() {
                return Err(err);
            }
            return Ok((usize_val, csize_val, offset_val));
        }
        off += 4 + len;
    }
    Err(err)
}

fn validate_member_name(name: &str, is_dir: bool) -> Result<String> {
    let err = "invalid_archive";
    if name.is_empty() || name.len() > MAX_NAME_LEN {
        return Err(err);
    }
    if name.starts_with('/')
        || name.bytes().any(|b| b < 0x20 || b == 0x7f || b == b'\\' || b == b':')
    {
        return Err(err);
    }
    if !is_dir && name.ends_with('/') {
        return Err(err);
    }
    let trimmed = name.trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(err);
    }
    if trimmed.split('/').any(|s| matches!(s, "" | "." | "..")) {
        return Err(err);
    }
    Ok(trimmed.to_ascii_lowercase())
}

struct CdEntry<'a> {
    name: &'a str,
    lower_canonical: String,
    is_dir: bool,
    flags: u16,
    method: u16,
    crc32: u32,
    compressed_size: usize,
    uncompressed_size: usize,
    local_header_offset: usize,
    used_zip64: bool,
}

fn read_zip(bytes: &[u8], limit: usize, preserve_case: bool) -> Result<HashMap<String, Vec<u8>>> {
    let err = "invalid_archive";
    let eocd = find_eocd(bytes)?;
    let cd_end = eocd.cd_offset.checked_add(eocd.cd_size).ok_or(err)?;
    if cd_end != eocd.cd_end_bound || cd_end > bytes.len() {
        return Err(err);
    }

    let mut cursor = eocd.cd_offset;
    let mut entries = Vec::with_capacity(eocd.entries);
    let mut seen_names = HashSet::with_capacity(eocd.entries);
    let mut dir_prefixes = HashSet::new();
    let mut file_names = HashSet::new();
    let mut left = limit;

    for _ in 0..eocd.entries {
        if cursor + 46 > cd_end || bytes[cursor..cursor + 4] != SIG_CDH {
            return Err(err);
        }
        let version_made_by = read_u16(bytes, cursor + 4)?;
        let flags = read_u16(bytes, cursor + 8)?;
        let method = read_u16(bytes, cursor + 10)?;
        let crc = read_u32(bytes, cursor + 16)?;
        let raw_csize = read_u32(bytes, cursor + 20)?;
        let raw_usize = read_u32(bytes, cursor + 24)?;
        let name_len = usize::from(read_u16(bytes, cursor + 28)?);
        let extra_len = usize::from(read_u16(bytes, cursor + 30)?);
        let comment_len = usize::from(read_u16(bytes, cursor + 32)?);
        let disk_start = read_u16(bytes, cursor + 34)?;
        let external_attr = read_u32(bytes, cursor + 38)?;
        let raw_lfh_off = read_u32(bytes, cursor + 42)?;

        let name_start = cursor + 46;
        let name_end = name_start.checked_add(name_len).ok_or(err)?;
        let extra_end = name_end.checked_add(extra_len).ok_or(err)?;
        let next_cursor = extra_end.checked_add(comment_len).ok_or(err)?;
        if next_cursor > cd_end || disk_start != 0 {
            return Err(err);
        }

        if flags & (FLAG_ENCRYPTED | FLAG_STRONG_ENCRYPTED) != 0 {
            return Err(err);
        }
        if method != METHOD_STORED && method != METHOD_DEFLATE {
            return Err(err);
        }

        let name = std::str::from_utf8(&bytes[name_start..name_end]).map_err(|_| err)?;
        let extra = &bytes[name_end..extra_end];

        let need_u = raw_usize == 0xFFFF_FFFF;
        let need_c = raw_csize == 0xFFFF_FFFF;
        let need_o = raw_lfh_off == 0xFFFF_FFFF;
        let used_zip64 = need_u || need_c || need_o;
        let (uncompressed_size, compressed_size, local_header_offset) = if used_zip64 {
            let (zu, zc, zo) = parse_zip64_extra(extra, need_u, need_c, need_o)?;
            let u = zu.unwrap_or(u64::from(raw_usize));
            let c = zc.unwrap_or(u64::from(raw_csize));
            let o = zo.unwrap_or(u64::from(raw_lfh_off));
            (
                usize::try_from(u).map_err(|_| err)?,
                usize::try_from(c).map_err(|_| err)?,
                usize::try_from(o).map_err(|_| err)?,
            )
        } else {
            (raw_usize as usize, raw_csize as usize, raw_lfh_off as usize)
        };

        // Strict file type & symlink rejection across both Unix and DOS creator systems.
        let creator_os = version_made_by >> 8;
        let unix_mode = external_attr >> 16;
        let unix_ftype = unix_mode & UNIX_FILETYPE_MASK;
        if unix_ftype == UNIX_S_IFLNK {
            return Err(err);
        }
        let is_dir = if creator_os == 3 || creator_os == 19 {
            match unix_ftype {
                UNIX_S_IFDIR => true,
                UNIX_S_IFREG => false,
                0 => name.ends_with('/'),
                _ => return Err(err), // reject FIFOs, devices, sockets, symlinks
            }
        } else {
            if unix_ftype != 0 && unix_ftype != UNIX_S_IFREG && unix_ftype != UNIX_S_IFDIR {
                return Err(err);
            }
            unix_ftype == UNIX_S_IFDIR || (external_attr & DOS_ATTR_DIR != 0) || name.ends_with('/')
        };

        let lower_canonical = validate_member_name(name, is_dir)?;
        // Reject ANY exact or case-colliding duplicate member (even when preserve_case is true).
        if !seen_names.insert(lower_canonical.clone()) {
            return Err(err);
        }
        // Track parent directory prefixes to reject file/directory path ambiguity.
        let mut prefix = lower_canonical.as_str();
        while let Some((parent, _)) = prefix.rsplit_once('/') {
            dir_prefixes.insert(parent.to_owned());
            prefix = parent;
        }
        if is_dir {
            dir_prefixes.insert(lower_canonical.clone());
            if uncompressed_size != 0 || compressed_size != 0 {
                return Err(err);
            }
        } else {
            file_names.insert(lower_canonical.clone());
            if method == METHOD_STORED && compressed_size != uncompressed_size {
                return Err(err);
            }
            left = left.checked_sub(uncompressed_size).ok_or(err)?;
        }

        entries.push(CdEntry {
            name,
            lower_canonical,
            is_dir,
            flags,
            method,
            crc32: crc,
            compressed_size,
            uncompressed_size,
            local_header_offset,
            used_zip64,
        });
        cursor = next_cursor;
    }

    // Must consume the entire Central Directory exactly (no trailing unindexed bytes).
    if cursor != cd_end {
        return Err(err);
    }
    // Reject file/directory prefix collision (e.g. file "metadata" and "metadata/plate_1.gcode").
    if file_names.iter().any(|f| dir_prefixes.contains(f)) {
        return Err(err);
    }

    // Pass 1: Validate all Local File Headers, data descriptors, and strict non-overlapping
    // extents BEFORE decompressing any payload (defeats ZIP smuggling and Fifield overlap bombs).
    let mut extents: Vec<(usize, usize)> = Vec::with_capacity(entries.len());
    let mut payloads: Vec<(usize, usize)> = Vec::with_capacity(entries.len());

    for entry in &entries {
        let off = entry.local_header_offset;
        if off.checked_add(30).is_none_or(|end| end > eocd.cd_offset) {
            return Err(err);
        }
        if bytes[off..off + 4] != SIG_LFH {
            return Err(err);
        }
        let lfh_flags = read_u16(bytes, off + 6)?;
        let lfh_method = read_u16(bytes, off + 8)?;
        let lfh_crc = read_u32(bytes, off + 14)?;
        let lfh_csize = read_u32(bytes, off + 18)?;
        let lfh_usize = read_u32(bytes, off + 22)?;
        let lfh_name_len = usize::from(read_u16(bytes, off + 26)?);
        let lfh_extra_len = usize::from(read_u16(bytes, off + 28)?);

        let lfh_name_start = off + 30;
        let lfh_name_end = lfh_name_start.checked_add(lfh_name_len).ok_or(err)?;
        let data_start = lfh_name_end.checked_add(lfh_extra_len).ok_or(err)?;
        let data_end = data_start.checked_add(entry.compressed_size).ok_or(err)?;
        if data_end > eocd.cd_offset {
            return Err(err);
        }

        // Exact LFH <-> CD agreement on critical flags, compression method, and filename.
        if (lfh_flags & FLAG_MASK_CRITICAL) != (entry.flags & FLAG_MASK_CRITICAL)
            || lfh_method != entry.method
            || &bytes[lfh_name_start..lfh_name_end] != entry.name.as_bytes()
        {
            return Err(err);
        }

        let entry_end = if entry.flags & FLAG_DATA_DESCRIPTOR != 0 {
            let lfh_zero = lfh_crc == 0 && lfh_csize == 0 && lfh_usize == 0;
            let lfh_matches = lfh_crc == entry.crc32
                && (lfh_csize as usize == entry.compressed_size || lfh_csize == 0xFFFF_FFFF)
                && (lfh_usize as usize == entry.uncompressed_size || lfh_usize == 0xFFFF_FFFF);
            if !lfh_zero && !lfh_matches {
                return Err(err);
            }
            verify_data_descriptor(bytes, data_end, eocd.cd_offset, entry)?
        } else {
            let lfh_extra = &bytes[lfh_name_end..data_start];
            let (lu, lc) = if lfh_usize == 0xFFFF_FFFF || lfh_csize == 0xFFFF_FFFF {
                let (zu, zc, _) = parse_zip64_extra(
                    lfh_extra,
                    lfh_usize == 0xFFFF_FFFF,
                    lfh_csize == 0xFFFF_FFFF,
                    false,
                )?;
                (
                    usize::try_from(zu.unwrap_or(u64::from(lfh_usize))).map_err(|_| err)?,
                    usize::try_from(zc.unwrap_or(u64::from(lfh_csize))).map_err(|_| err)?,
                )
            } else {
                (lfh_usize as usize, lfh_csize as usize)
            };
            if lfh_crc != entry.crc32 || lc != entry.compressed_size || lu != entry.uncompressed_size
            {
                return Err(err);
            }
            data_end
        };

        extents.push((off, entry_end));
        payloads.push((data_start, data_end));
    }

    // Verify no two entries overlap in byte offsets before touching any compressed payload.
    extents.sort_unstable_by_key(|&(start, _)| start);
    for pair in extents.windows(2) {
        if pair[0].1 > pair[1].0 {
            return Err(err);
        }
    }

    // Pass 2: Bounded decompression and CRC-32 verification.
    let mut files = HashMap::with_capacity(entries.len());
    for (entry, &(data_start, data_end)) in entries.iter().zip(&payloads) {
        if entry.is_dir {
            continue;
        }
        let payload = &bytes[data_start..data_end];
        let data = match entry.method {
            METHOD_STORED => {
                if payload.len() != entry.uncompressed_size {
                    return Err(err);
                }
                payload.to_vec()
            }
            METHOD_DEFLATE => inflate_bounded(payload, entry.uncompressed_size)?,
            _ => return Err(err),
        };
        if data.len() != entry.uncompressed_size || crc32(&data) != entry.crc32 {
            return Err(err);
        }
        let key = if preserve_case {
            entry.name.to_owned()
        } else {
            entry.lower_canonical.clone()
        };
        if files.insert(key, data).is_some() {
            return Err(err);
        }
    }

    Ok(files)
}

fn verify_data_descriptor(
    bytes: &[u8],
    data_end: usize,
    cd_offset: usize,
    entry: &CdEntry<'_>,
) -> Result<usize> {
    let err = "invalid_archive";
    let has_sig = bytes.get(data_end..data_end + 4) == Some(&SIG_DD);
    let body = if has_sig { data_end + 4 } else { data_end };
    if entry.used_zip64 {
        let end = body.checked_add(20).ok_or(err)?;
        if end > cd_offset {
            return Err(err);
        }
        let dd_crc = read_u32(bytes, body)?;
        let dd_csize = usize::try_from(read_u64(bytes, body + 4)?).map_err(|_| err)?;
        let dd_usize = usize::try_from(read_u64(bytes, body + 12)?).map_err(|_| err)?;
        if dd_crc == entry.crc32
            && dd_csize == entry.compressed_size
            && dd_usize == entry.uncompressed_size
        {
            return Ok(end);
        }
        return Err(err);
    }
    let end = body.checked_add(12).ok_or(err)?;
    if end > cd_offset {
        return Err(err);
    }
    let dd_crc = read_u32(bytes, body)?;
    let dd_csize = read_u32(bytes, body + 4)? as usize;
    let dd_usize = read_u32(bytes, body + 8)? as usize;
    if dd_crc != entry.crc32
        || dd_csize != entry.compressed_size
        || dd_usize != entry.uncompressed_size
    {
        return Err(err);
    }
    Ok(end)
}

// ---------- Pure-Rust RFC 1951 DEFLATE (zero unsafe, strictly bounded) ----------

const MAX_BITS: usize = 15;

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    buf: u64,
    bits: u32,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0, buf: 0, bits: 0 }
    }

    #[inline]
    fn fill(&mut self) {
        while self.bits <= 56 && self.pos < self.data.len() {
            self.buf |= u64::from(self.data[self.pos]) << self.bits;
            self.bits += 8;
            self.pos += 1;
        }
    }

    #[inline]
    fn read_bits(&mut self, n: u32) -> Result<u32> {
        if n == 0 {
            return Ok(0);
        }
        if self.bits < n {
            self.fill();
            if self.bits < n {
                return Err("invalid_archive");
            }
        }
        let val = (self.buf & ((1u64 << n) - 1)) as u32;
        self.buf >>= n;
        self.bits -= n;
        Ok(val)
    }

    fn align_byte_and_rewind(&mut self) {
        let discard = self.bits & 7;
        self.buf >>= discard;
        self.bits -= discard;
        let unused_bytes = (self.bits as usize) / 8;
        self.pos -= unused_bytes;
        self.buf = 0;
        self.bits = 0;
    }

    fn read_aligned_slice(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self.pos.checked_add(len).ok_or("invalid_archive")?;
        let slice = self.data.get(self.pos..end).ok_or("invalid_archive")?;
        self.pos = end;
        Ok(slice)
    }
}

struct Huffman {
    counts: [u16; MAX_BITS + 1],
    first_code: [u32; MAX_BITS + 1],
    first_sym: [u16; MAX_BITS + 1],
    symbols: Vec<u16>,
    max_len: usize,
}

impl Huffman {
    fn from_lengths(lengths: &[u8]) -> Result<Self> {
        let err = "invalid_archive";
        let mut counts = [0u16; MAX_BITS + 1];
        let mut total = 0usize;
        let mut max_len = 0usize;
        for &len in lengths {
            let l = usize::from(len);
            if l > MAX_BITS {
                return Err(err);
            }
            if l > 0 {
                counts[l] += 1;
                total += 1;
                max_len = max_len.max(l);
            }
        }
        let mut left: i32 = 1;
        for bits in 1..=MAX_BITS {
            left = (left << 1) - i32::from(counts[bits]);
            if left < 0 {
                return Err(err);
            }
        }
        // RFC 1951 permits empty distance tables (unused) and 1-code length-1 tables;
        // multi-symbol tables must be complete (left == 0).
        if total > 1 && left != 0 {
            return Err(err);
        }
        let mut first_code = [0u32; MAX_BITS + 1];
        let mut first_sym = [0u16; MAX_BITS + 1];
        let mut offsets = [0usize; MAX_BITS + 1];
        let mut code = 0u32;
        let mut sym_idx = 0usize;
        for bits in 1..=MAX_BITS {
            first_code[bits] = code;
            first_sym[bits] = sym_idx as u16;
            offsets[bits] = sym_idx;
            code = (code + u32::from(counts[bits])) << 1;
            sym_idx += usize::from(counts[bits]);
        }
        let mut symbols = vec![0u16; total];
        for (sym, &len) in lengths.iter().enumerate() {
            let l = usize::from(len);
            if l > 0 {
                symbols[offsets[l]] = sym as u16;
                offsets[l] += 1;
            }
        }
        Ok(Self { counts, first_code, first_sym, symbols, max_len })
    }

    #[inline]
    fn decode(&self, reader: &mut BitReader<'_>) -> Result<u16> {
        if self.max_len == 0 {
            return Err("invalid_archive");
        }
        if reader.bits < self.max_len as u32 {
            reader.fill();
        }
        let mut code = 0u32;
        for len in 1..=self.max_len {
            if reader.bits == 0 {
                reader.fill();
                if reader.bits == 0 {
                    return Err("invalid_archive");
                }
            }
            code = (code << 1) | ((reader.buf & 1) as u32);
            reader.buf >>= 1;
            reader.bits -= 1;
            let count = u32::from(self.counts[len]);
            let first = self.first_code[len];
            if code >= first && code - first < count {
                let idx = usize::from(self.first_sym[len]) + (code - first) as usize;
                return Ok(self.symbols[idx]);
            }
        }
        Err("invalid_archive")
    }
}

fn fixed_tables() -> Result<(Huffman, Huffman)> {
    let mut litlen = [0u8; 288];
    litlen[0..=143].fill(8);
    litlen[144..=255].fill(9);
    litlen[256..=279].fill(7);
    litlen[280..=287].fill(8);
    let dist = [5u8; 32];
    Ok((Huffman::from_lengths(&litlen)?, Huffman::from_lengths(&dist)?))
}

fn dynamic_tables(reader: &mut BitReader<'_>) -> Result<(Huffman, Huffman)> {
    const CL_ORDER: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];
    let err = "invalid_archive";
    let hlit = reader.read_bits(5)? as usize + 257;
    let hdist = reader.read_bits(5)? as usize + 1;
    let hclen = reader.read_bits(4)? as usize + 4;
    if hlit > 286 || hdist > 30 {
        return Err(err);
    }
    let mut cl_lengths = [0u8; 19];
    for &idx in &CL_ORDER[..hclen] {
        cl_lengths[idx] = reader.read_bits(3)? as u8;
    }
    let cl_tree = Huffman::from_lengths(&cl_lengths)?;
    let total = hlit + hdist;
    let mut lengths = Vec::with_capacity(total);
    while lengths.len() < total {
        let sym = cl_tree.decode(reader)?;
        match sym {
            0..=15 => lengths.push(sym as u8),
            16 => {
                let prev = *lengths.last().ok_or(err)?;
                let repeat = reader.read_bits(2)? as usize + 3;
                if lengths.len() + repeat > total {
                    return Err(err);
                }
                lengths.resize(lengths.len() + repeat, prev);
            }
            17 => {
                let repeat = reader.read_bits(3)? as usize + 3;
                if lengths.len() + repeat > total {
                    return Err(err);
                }
                lengths.resize(lengths.len() + repeat, 0);
            }
            18 => {
                let repeat = reader.read_bits(7)? as usize + 11;
                if lengths.len() + repeat > total {
                    return Err(err);
                }
                lengths.resize(lengths.len() + repeat, 0);
            }
            _ => return Err(err),
        }
    }
    // Literal/length tree MUST define End-Of-Block symbol 256.
    if lengths.get(256).copied().unwrap_or(0) == 0 {
        return Err(err);
    }
    Ok((
        Huffman::from_lengths(&lengths[..hlit])?,
        Huffman::from_lengths(&lengths[hlit..])?,
    ))
}

fn inflate_bounded(compressed: &[u8], expected_len: usize) -> Result<Vec<u8>> {
    const LEN_BASE: [usize; 29] = [
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
        131, 163, 195, 227, 258,
    ];
    const LEN_EXTRA: [u32; 29] = [
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
    ];
    const DIST_BASE: [usize; 30] = [
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
        2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
    ];
    const DIST_EXTRA: [u32; 30] = [
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12,
        13, 13,
    ];
    let err = "invalid_archive";
    let mut reader = BitReader::new(compressed);
    let mut out = Vec::with_capacity(expected_len.min(64 * 1024));

    loop {
        let bfinal = reader.read_bits(1)?;
        let btype = reader.read_bits(2)?;
        match btype {
            0 => {
                reader.align_byte_and_rewind();
                let header = reader.read_aligned_slice(4)?;
                let len = u16::from_le_bytes([header[0], header[1]]);
                let nlen = u16::from_le_bytes([header[2], header[3]]);
                if len != !nlen {
                    return Err(err);
                }
                let n = usize::from(len);
                if out.len().checked_add(n).is_none_or(|t| t > expected_len) {
                    return Err(err);
                }
                out.extend_from_slice(reader.read_aligned_slice(n)?);
            }
            1 | 2 => {
                let (litlen, dist) = if btype == 1 {
                    fixed_tables()?
                } else {
                    dynamic_tables(&mut reader)?
                };
                loop {
                    let sym = litlen.decode(&mut reader)?;
                    if sym < 256 {
                        if out.len() >= expected_len {
                            return Err(err);
                        }
                        out.push(sym as u8);
                    } else if sym == 256 {
                        break;
                    } else if sym <= 285 {
                        let idx = usize::from(sym - 257);
                        let length = LEN_BASE[idx] + reader.read_bits(LEN_EXTRA[idx])? as usize;
                        let dsym = usize::from(dist.decode(&mut reader)?);
                        if dsym >= 30 {
                            return Err(err);
                        }
                        let distance =
                            DIST_BASE[dsym] + reader.read_bits(DIST_EXTRA[dsym])? as usize;
                        if distance == 0
                            || distance > out.len()
                            || out.len().checked_add(length).is_none_or(|t| t > expected_len)
                        {
                            return Err(err);
                        }
                        // Copy byte-by-byte to handle overlapping LZ77 RLE matches safely.
                        for _ in 0..length {
                            let byte = out[out.len() - distance];
                            out.push(byte);
                        }
                    } else {
                        return Err(err);
                    }
                }
            }
            _ => return Err(err),
        }
        if bfinal == 1 {
            break;
        }
    }

    reader.align_byte_and_rewind();
    if reader.pos != compressed.len() || out.len() != expected_len {
        return Err(err);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_raw_zip(entries: &[(&str, &[u8], u32, u16)]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cd = Vec::new();
        for &(name, data, ext_attr, method) in entries {
            let offset = out.len() as u32;
            let crc = crc32(data);
            out.extend(SIG_LFH);
            out.extend(20u16.to_le_bytes());
            out.extend(0u16.to_le_bytes());
            out.extend(method.to_le_bytes());
            out.extend([0, 0, 33, 0]);
            out.extend(crc.to_le_bytes());
            out.extend((data.len() as u32).to_le_bytes());
            out.extend((data.len() as u32).to_le_bytes());
            out.extend((name.len() as u16).to_le_bytes());
            out.extend(0u16.to_le_bytes());
            out.extend(name.as_bytes());
            out.extend(data);

            cd.extend(SIG_CDH);
            cd.extend([20, 3]); // Unix
            cd.extend(20u16.to_le_bytes());
            cd.extend(0u16.to_le_bytes());
            cd.extend(method.to_le_bytes());
            cd.extend([0, 0, 33, 0]);
            cd.extend(crc.to_le_bytes());
            cd.extend((data.len() as u32).to_le_bytes());
            cd.extend((data.len() as u32).to_le_bytes());
            cd.extend((name.len() as u16).to_le_bytes());
            cd.extend([0; 6]); // extra_len(2) + comment_len(2) + disk_start(2)
            cd.extend(0u16.to_le_bytes()); // internal_attr(2)
            cd.extend(ext_attr.to_le_bytes());
            cd.extend(offset.to_le_bytes());
            cd.extend(name.as_bytes());
        }
        let cd_offset = out.len() as u32;
        out.extend(&cd);
        out.extend(SIG_EOCD);
        out.extend([0; 4]);
        out.extend((entries.len() as u16).to_le_bytes());
        out.extend((entries.len() as u16).to_le_bytes());
        out.extend((cd.len() as u32).to_le_bytes());
        out.extend(cd_offset.to_le_bytes());
        out.extend(0u16.to_le_bytes());
        out
    }

    #[test]
    fn bounded_fixture() {
        let fixture = crate::project::BASELINE;
        assert!(unpack(fixture, 100).is_err());
        assert_eq!(unpack(fixture, 1 << 20).unwrap().len(), 8);
        assert!(unpack(&fixture[..500], 65536).is_err());
        assert!(crate::inspect::report(fixture, b"", fixture, 0).is_err());
    }

    #[test]
    fn unpacks_deflated_data_descriptor_box_fixture() {
        let box_3mf = include_bytes!("../examples/source/box.3mf");
        let files = unpack(box_3mf, 1 << 20).unwrap();
        assert_eq!(files.len(), 3);
        assert!(files.contains_key("3d/3dmodel.model"));
        assert!(files.contains_key("_rels/.rels"));
        assert!(files.contains_key("[content_types].xml"));
    }

    #[test]
    fn rejects_ambiguous_duplicates_traversal_symlinks_and_tampering() {
        let reg = 0o100644u32 << 16;
        let lnk = 0o120777u32 << 16;
        let fifo = 0o010644u32 << 16;

        // Exact duplicate & case-colliding duplicate
        let dup = build_raw_zip(&[("a.txt", b"1", reg, 0), ("a.txt", b"2", reg, 0)]);
        assert!(unpack(&dup, 1024).is_err());
        let case_dup = build_raw_zip(&[
            ("Metadata/plate_1.gcode", b"G1 X1", reg, 0),
            ("metadata/plate_1.gcode", b"G1 X2", reg, 0),
        ]);
        assert!(unpack(&case_dup, 1024).is_err());
        assert!(original_names(&case_dup, 1024).is_err());

        // Symlink and FIFO
        assert!(unpack(&build_raw_zip(&[("link", b"/etc/passwd", lnk, 0)]), 1024).is_err());
        assert!(unpack(&build_raw_zip(&[("pipe", b"", fifo, 0)]), 1024).is_err());

        // Path traversal / absolute / backslash / colon / NUL
        for bad in ["../evil", "a/../b", "/abs/path", "a\\b", "C:file", "a//b", "./a", "a\0b"] {
            assert!(unpack(&build_raw_zip(&[(bad, b"x", reg, 0)]), 1024).is_err(), "{bad:?}");
        }

        // Trailing garbage after EOCD
        let mut trailing = build_raw_zip(&[("ok.txt", b"hello", reg, 0)]);
        assert_eq!(unpack(&trailing, 1024).unwrap()["ok.txt"], b"hello");
        trailing.extend(b"EXTRA");
        assert!(unpack(&trailing, 1024).is_err());

        // CRC mismatch
        let mut bad_crc = build_raw_zip(&[("ok.txt", b"hello", reg, 0)]);
        let pos = bad_crc.windows(5).position(|w| w == b"hello").unwrap();
        bad_crc[pos] ^= 1;
        assert!(unpack(&bad_crc, 1024).is_err());
    }

    #[test]
    fn md5_matches_rfc1321_vectors() {
        assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            md5_hex(b"message digest"),
            "f96b697d7cb7938d525a2f31aaf161d0"
        );
    }
}
