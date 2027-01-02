//! Clean-room, pure-Rust `#![forbid(unsafe_code)]` Prusa Binary G-code (`bgcode`) Format v1 decoder.
//!
//! NEVER links AGPL `prusa3d/libbgcode`. Implements the public `bgcode` Format v1 binary
//! container specification from scratch, reusing `crate::archive::crc32` for IEEE CRC-32
//! block verification and strictly bounding every decompression and MeatPack expansion
//! against memory/expansion bombs.
//!
//! Supported blocks:
//! - `FileMetadata` (type 0, INI)
//! - `GCode` (type 1, `None` / `MeatPack` / `MeatPackComments`)
//! - `SlicerMetadata` (type 2, INI)
//! - `PrinterMetadata` (type 3, INI)
//! - `PrintMetadata` (type 4, INI)
//! - `Thumbnail` (type 5, PNG / JPG / QOI)
//!
//! Supported compressions:
//! - `None` (0)
//! - `Deflate` (1, RFC 1950 zlib + RFC 1951 DEFLATE + Adler-32)
//! - `Heatshrink11_4` (2, LZSS window=2048, lookahead=16)
//! - `Heatshrink12_4` (3, LZSS window=4096, lookahead=16)
#![forbid(unsafe_code)]

use crate::{Result, archive};
use std::collections::BTreeMap;

pub const MAGIC: [u8; 4] = *b"GCDE";
pub const FORMAT_VERSION_1: u32 = 1;
pub const DEFAULT_MAX_UNCOMPRESSED_BYTES: usize = 256 << 20;
pub const DEFAULT_MAX_BLOCKS: usize = 65_536;

// MeatPack protocol bytes (Scott Mudge / Prusa `libbgcode` specification)
const MP_SIGNAL_BYTE: u8 = 0xFF;
const MP_CMD_ENABLE_PACKING: u8 = 0xFB;
const MP_CMD_DISABLE_PACKING: u8 = 0xFA;
const MP_CMD_RESET_ALL: u8 = 0xF9;
const MP_CMD_QUERY_CONFIG: u8 = 0xF8;
const MP_CMD_ENABLE_NO_SPACES: u8 = 0xF7;
const MP_CMD_DISABLE_NO_SPACES: u8 = 0xF6;
const MP_FULL_WIDTH_NIBBLE: u8 = 0x0F;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum ChecksumType {
    None = 0,
    Crc32 = 1,
}

impl ChecksumType {
    fn from_u16(raw: u16) -> Result<Self> {
        match raw {
            0 => Ok(Self::None),
            1 => Ok(Self::Crc32),
            _ => Err("invalid_bgcode"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum BlockType {
    FileMetadata = 0,
    GCode = 1,
    SlicerMetadata = 2,
    PrinterMetadata = 3,
    PrintMetadata = 4,
    Thumbnail = 5,
}

impl BlockType {
    fn from_u16(raw: u16) -> Result<Self> {
        match raw {
            0 => Ok(Self::FileMetadata),
            1 => Ok(Self::GCode),
            2 => Ok(Self::SlicerMetadata),
            3 => Ok(Self::PrinterMetadata),
            4 => Ok(Self::PrintMetadata),
            5 => Ok(Self::Thumbnail),
            _ => Err("invalid_bgcode"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum Compression {
    None = 0,
    Deflate = 1,
    Heatshrink11_4 = 2,
    Heatshrink12_4 = 3,
}

impl Compression {
    fn from_u16(raw: u16) -> Result<Self> {
        match raw {
            0 => Ok(Self::None),
            1 => Ok(Self::Deflate),
            2 => Ok(Self::Heatshrink11_4),
            3 => Ok(Self::Heatshrink12_4),
            _ => Err("invalid_bgcode"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum MetadataEncoding {
    Ini = 0,
}

impl MetadataEncoding {
    fn from_u16(raw: u16) -> Result<Self> {
        match raw {
            0 => Ok(Self::Ini),
            _ => Err("invalid_bgcode"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum GCodeEncoding {
    None = 0,
    /// Standard MeatPack (packs motion commands; toggles packing off around `;` comments).
    MeatPack = 1,
    /// MeatPack including comments (keeps packing active across comments).
    MeatPackComments = 2,
}

impl GCodeEncoding {
    fn from_u16(raw: u16) -> Result<Self> {
        match raw {
            0 => Ok(Self::None),
            1 => Ok(Self::MeatPack),
            2 => Ok(Self::MeatPackComments),
            _ => Err("invalid_bgcode"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum ThumbnailFormat {
    Png = 0,
    Jpg = 1,
    Qoi = 2,
}

impl ThumbnailFormat {
    fn from_u16(raw: u16) -> Result<Self> {
        match raw {
            0 => Ok(Self::Png),
            1 => Ok(Self::Jpg),
            2 => Ok(Self::Qoi),
            _ => Err("invalid_bgcode"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Thumbnail {
    pub format: ThumbnailFormat,
    pub width: u16,
    pub height: u16,
    pub compression: Compression,
    pub data: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GCodeBlock {
    pub compression: Compression,
    pub encoding: GCodeEncoding,
    pub text: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodeOptions {
    pub max_uncompressed_bytes: usize,
    pub max_blocks: usize,
    pub require_crc32: bool,
}

impl Default for DecodeOptions {
    fn default() -> Self {
        Self {
            max_uncompressed_bytes: DEFAULT_MAX_UNCOMPRESSED_BYTES,
            max_blocks: DEFAULT_MAX_BLOCKS,
            require_crc32: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BgcodeFile {
    pub version: u32,
    pub checksum_type: ChecksumType,
    pub file_metadata: BTreeMap<String, String>,
    pub printer_metadata: BTreeMap<String, String>,
    pub print_metadata: BTreeMap<String, String>,
    pub slicer_metadata: BTreeMap<String, String>,
    pub thumbnails: Vec<Thumbnail>,
    pub gcode_blocks: Vec<GCodeBlock>,
    pub blocks_decoded: usize,
    pub total_uncompressed_bytes: usize,
}

impl BgcodeFile {
    /// Concatenate all decoded G-code blocks losslessly into plain text G-code.
    pub fn gcode(&self) -> String {
        let total: usize = self.gcode_blocks.iter().map(|b| b.text.len()).sum();
        let mut out = String::with_capacity(total);
        for block in &self.gcode_blocks {
            out.push_str(&block.text);
        }
        out
    }

    /// Pipe the decoded G-code directly into the independent `verify::verify_gcode` verifier.
    pub fn verify_with_policy(
        &self,
        policy: &crate::verify::VerifyPolicy,
        reference: Option<&crate::verify::ReferenceField>,
    ) -> crate::verify::VerifyReport {
        let gcode = self.gcode();
        crate::verify::verify_gcode(&gcode, policy, reference)
    }
}

fn read_u16_le(bytes: &[u8], off: &mut usize) -> Result<u16> {
    let end = off.checked_add(2).ok_or("invalid_bgcode")?;
    let slice = bytes.get(*off..end).ok_or("invalid_bgcode")?;
    *off = end;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(bytes: &[u8], off: &mut usize) -> Result<u32> {
    let end = off.checked_add(4).ok_or("invalid_bgcode")?;
    let slice = bytes.get(*off..end).ok_or("invalid_bgcode")?;
    *off = end;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn parse_ini_block(data: &[u8], target: &mut BTreeMap<String, String>) -> Result<()> {
    if data.contains(&0) {
        return Err("invalid_bgcode");
    }
    let text = std::str::from_utf8(data).map_err(|_| "invalid_bgcode")?;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        let (k, v) = line.split_once('=').ok_or("invalid_bgcode")?;
        let key = k.trim();
        if key.is_empty() {
            return Err("invalid_bgcode");
        }
        target.insert(key.to_owned(), v.trim().to_owned());
    }
    Ok(())
}

/// Decode a `bgcode` Format v1 binary payload with a strict total uncompressed budget.
pub fn decode(data: &[u8], max_uncompressed_bytes: usize) -> Result<BgcodeFile> {
    decode_with_options(
        data,
        DecodeOptions {
            max_uncompressed_bytes,
            ..DecodeOptions::default()
        },
    )
}

/// Decode a `bgcode` Format v1 binary payload with explicit bounds and checksum requirements.
pub fn decode_with_options(data: &[u8], options: DecodeOptions) -> Result<BgcodeFile> {
    if data.len() < 10 || data[0..4] != MAGIC {
        return Err("invalid_bgcode");
    }
    let mut off = 4usize;
    let version = read_u32_le(data, &mut off)?;
    if version != FORMAT_VERSION_1 {
        return Err("unsupported_bgcode_version");
    }
    let checksum_type = ChecksumType::from_u16(read_u16_le(data, &mut off)?)?;
    if options.require_crc32 && checksum_type != ChecksumType::Crc32 {
        return Err("checksum_required");
    }

    let mut file = BgcodeFile {
        version,
        checksum_type,
        file_metadata: BTreeMap::new(),
        printer_metadata: BTreeMap::new(),
        print_metadata: BTreeMap::new(),
        slicer_metadata: BTreeMap::new(),
        thumbnails: Vec::new(),
        gcode_blocks: Vec::new(),
        blocks_decoded: 0,
        total_uncompressed_bytes: 0,
    };

    while off < data.len() {
        if file.blocks_decoded >= options.max_blocks {
            return Err("resource_limit");
        }
        let block_start = off;
        let block_type = BlockType::from_u16(read_u16_le(data, &mut off)?)?;
        let compression = Compression::from_u16(read_u16_le(data, &mut off)?)?;
        let uncompressed_size =
            usize::try_from(read_u32_le(data, &mut off)?).map_err(|_| "resource_limit")?;
        let stored_size = if compression == Compression::None {
            uncompressed_size
        } else {
            usize::try_from(read_u32_le(data, &mut off)?).map_err(|_| "resource_limit")?
        };

        // Fail closed before allocating or decompressing if declared size exceeds remaining budget.
        let next_total = file
            .total_uncompressed_bytes
            .checked_add(uncompressed_size)
            .ok_or("resource_limit")?;
        if next_total > options.max_uncompressed_bytes {
            return Err("resource_limit");
        }

        // Parse block-specific uncompressed parameters (included in CRC-32 calculation).
        let (gcode_encoding, thumb_params) = match block_type {
            BlockType::FileMetadata
            | BlockType::SlicerMetadata
            | BlockType::PrinterMetadata
            | BlockType::PrintMetadata => {
                let _enc = MetadataEncoding::from_u16(read_u16_le(data, &mut off)?)?;
                (None, None)
            }
            BlockType::GCode => {
                let enc = GCodeEncoding::from_u16(read_u16_le(data, &mut off)?)?;
                (Some(enc), None)
            }
            BlockType::Thumbnail => {
                let fmt = ThumbnailFormat::from_u16(read_u16_le(data, &mut off)?)?;
                let width = read_u16_le(data, &mut off)?;
                let height = read_u16_le(data, &mut off)?;
                if width == 0 || height == 0 {
                    return Err("invalid_bgcode");
                }
                (None, Some((fmt, width, height)))
            }
        };

        let payload_end = off.checked_add(stored_size).ok_or("invalid_bgcode")?;
        let payload = data.get(off..payload_end).ok_or("invalid_bgcode")?;
        off = payload_end;

        // Verify block CRC-32 over header + params + payload BEFORE any decompression!
        if checksum_type == ChecksumType::Crc32 {
            let expected_crc = read_u32_le(data, &mut off)?;
            let actual_crc = archive::crc32(&data[block_start..payload_end]);
            if actual_crc != expected_crc {
                return Err("checksum_mismatch");
            }
        }

        // Decompress payload strictly bounded to `uncompressed_size`.
        let decompressed = match compression {
            Compression::None => payload.to_vec(),
            Compression::Deflate => inflate_zlib_bounded(payload, uncompressed_size)?,
            Compression::Heatshrink11_4 => decode_heatshrink(payload, uncompressed_size, 11, 4)?,
            Compression::Heatshrink12_4 => decode_heatshrink(payload, uncompressed_size, 12, 4)?,
        };
        if decompressed.len() != uncompressed_size {
            return Err("invalid_bgcode");
        }

        let remaining_after_decomp = options
            .max_uncompressed_bytes
            .saturating_sub(file.total_uncompressed_bytes);

        match block_type {
            BlockType::FileMetadata => {
                parse_ini_block(&decompressed, &mut file.file_metadata)?;
                file.total_uncompressed_bytes = next_total;
            }
            BlockType::SlicerMetadata => {
                parse_ini_block(&decompressed, &mut file.slicer_metadata)?;
                file.total_uncompressed_bytes = next_total;
            }
            BlockType::PrinterMetadata => {
                parse_ini_block(&decompressed, &mut file.printer_metadata)?;
                file.total_uncompressed_bytes = next_total;
            }
            BlockType::PrintMetadata => {
                parse_ini_block(&decompressed, &mut file.print_metadata)?;
                file.total_uncompressed_bytes = next_total;
            }
            BlockType::Thumbnail => {
                let (format, width, height) = thumb_params.ok_or("invalid_bgcode")?;
                file.thumbnails.push(Thumbnail {
                    format,
                    width,
                    height,
                    compression,
                    data: decompressed,
                });
                file.total_uncompressed_bytes = next_total;
            }
            BlockType::GCode => {
                let encoding = gcode_encoding.ok_or("invalid_bgcode")?;
                let raw_gcode_bytes = match encoding {
                    GCodeEncoding::None => decompressed,
                    GCodeEncoding::MeatPack | GCodeEncoding::MeatPackComments => {
                        decode_meatpack(&decompressed, remaining_after_decomp)?
                    }
                };
                if raw_gcode_bytes.contains(&0) {
                    return Err("invalid_bgcode");
                }
                let accounted = raw_gcode_bytes.len().max(uncompressed_size);
                file.total_uncompressed_bytes = file
                    .total_uncompressed_bytes
                    .checked_add(accounted)
                    .filter(|&t| t <= options.max_uncompressed_bytes)
                    .ok_or("resource_limit")?;
                let text = String::from_utf8(raw_gcode_bytes).map_err(|_| "invalid_bgcode")?;
                file.gcode_blocks.push(GCodeBlock {
                    compression,
                    encoding,
                    text,
                });
            }
        }
        file.blocks_decoded += 1;
    }

    if file.blocks_decoded == 0 {
        return Err("invalid_bgcode");
    }
    Ok(file)
}

// ---------------------------------------------------------------------------
// Pure-Rust RFC 1950 Zlib / RFC 1951 DEFLATE (zero unsafe, strictly bounded)
// ---------------------------------------------------------------------------

const MAX_HUFFMAN_BITS: usize = 15;

fn adler32(data: &[u8]) -> u32 {
    const MOD_ADLER: u32 = 65_521;
    let mut s1: u32 = 1;
    let mut s2: u32 = 0;
    for chunk in data.chunks(5552) {
        for &b in chunk {
            s1 += u32::from(b);
            s2 += s1;
        }
        s1 %= MOD_ADLER;
        s2 %= MOD_ADLER;
    }
    (s2 << 16) | s1
}

struct LsbBitReader<'a> {
    data: &'a [u8],
    pos: usize,
    buf: u64,
    bits: u32,
}

impl<'a> LsbBitReader<'a> {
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
                return Err("invalid_bgcode");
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
        let end = self.pos.checked_add(len).ok_or("invalid_bgcode")?;
        let slice = self.data.get(self.pos..end).ok_or("invalid_bgcode")?;
        self.pos = end;
        Ok(slice)
    }
}

struct Huffman {
    counts: [u16; MAX_HUFFMAN_BITS + 1],
    first_code: [u32; MAX_HUFFMAN_BITS + 1],
    first_sym: [u16; MAX_HUFFMAN_BITS + 1],
    symbols: Vec<u16>,
    max_len: usize,
}

impl Huffman {
    fn from_lengths(lengths: &[u8]) -> Result<Self> {
        let err = "invalid_bgcode";
        let mut counts = [0u16; MAX_HUFFMAN_BITS + 1];
        let mut total = 0usize;
        let mut max_len = 0usize;
        for &len in lengths {
            let l = usize::from(len);
            if l > MAX_HUFFMAN_BITS {
                return Err(err);
            }
            if l > 0 {
                counts[l] += 1;
                total += 1;
                max_len = max_len.max(l);
            }
        }
        let mut left: i32 = 1;
        for &c in &counts[1..=MAX_HUFFMAN_BITS] {
            left = (left << 1) - i32::from(c);
            if left < 0 {
                return Err(err);
            }
        }
        if total > 1 && left != 0 {
            return Err(err);
        }
        let mut first_code = [0u32; MAX_HUFFMAN_BITS + 1];
        let mut first_sym = [0u16; MAX_HUFFMAN_BITS + 1];
        let mut offsets = [0usize; MAX_HUFFMAN_BITS + 1];
        let mut code = 0u32;
        let mut sym_idx = 0usize;
        for bits in 1..=MAX_HUFFMAN_BITS {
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
    fn decode(&self, reader: &mut LsbBitReader<'_>) -> Result<u16> {
        if self.max_len == 0 {
            return Err("invalid_bgcode");
        }
        if reader.bits < self.max_len as u32 {
            reader.fill();
        }
        let mut code = 0u32;
        for len in 1..=self.max_len {
            if reader.bits == 0 {
                reader.fill();
                if reader.bits == 0 {
                    return Err("invalid_bgcode");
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
        Err("invalid_bgcode")
    }
}

fn fixed_huffman_tables() -> Result<(Huffman, Huffman)> {
    let mut litlen = [0u8; 288];
    litlen[0..=143].fill(8);
    litlen[144..=255].fill(9);
    litlen[256..=279].fill(7);
    litlen[280..=287].fill(8);
    let dist = [5u8; 32];
    Ok((Huffman::from_lengths(&litlen)?, Huffman::from_lengths(&dist)?))
}

fn dynamic_huffman_tables(reader: &mut LsbBitReader<'_>) -> Result<(Huffman, Huffman)> {
    const CL_ORDER: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];
    let err = "invalid_bgcode";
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
    if lengths.get(256).copied().unwrap_or(0) == 0 {
        return Err(err);
    }
    Ok((
        Huffman::from_lengths(&lengths[..hlit])?,
        Huffman::from_lengths(&lengths[hlit..])?,
    ))
}

const DEFLATE_LEN_BASE: [usize; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const DEFLATE_LEN_EXTRA: [u32; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DEFLATE_DIST_BASE: [usize; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DEFLATE_DIST_EXTRA: [u32; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

fn inflate_raw_bounded(compressed: &[u8], expected_len: usize) -> Result<Vec<u8>> {
    let mut reader = LsbBitReader::new(compressed);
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
                    return Err("invalid_bgcode");
                }
                let n = usize::from(len);
                if out.len().checked_add(n).is_none_or(|t| t > expected_len) {
                    return Err("resource_limit");
                }
                out.extend_from_slice(reader.read_aligned_slice(n)?);
            }
            1 | 2 => {
                let (litlen, dist) = if btype == 1 {
                    fixed_huffman_tables()?
                } else {
                    dynamic_huffman_tables(&mut reader)?
                };
                loop {
                    let sym = litlen.decode(&mut reader)?;
                    if sym < 256 {
                        if out.len() >= expected_len {
                            return Err("resource_limit");
                        }
                        out.push(sym as u8);
                    } else if sym == 256 {
                        break;
                    } else if sym <= 285 {
                        let idx = usize::from(sym - 257);
                        let length =
                            DEFLATE_LEN_BASE[idx] + reader.read_bits(DEFLATE_LEN_EXTRA[idx])? as usize;
                        let dsym = usize::from(dist.decode(&mut reader)?);
                        if dsym >= 30 {
                            return Err("invalid_bgcode");
                        }
                        let distance =
                            DEFLATE_DIST_BASE[dsym] + reader.read_bits(DEFLATE_DIST_EXTRA[dsym])? as usize;
                        if distance == 0 || distance > out.len() {
                            return Err("invalid_bgcode");
                        }
                        if out.len().checked_add(length).is_none_or(|t| t > expected_len) {
                            return Err("resource_limit");
                        }
                        for _ in 0..length {
                            let byte = out[out.len() - distance];
                            out.push(byte);
                        }
                    } else {
                        return Err("invalid_bgcode");
                    }
                }
            }
            _ => return Err("invalid_bgcode"),
        }
        if bfinal == 1 {
            break;
        }
    }

    reader.align_byte_and_rewind();
    if reader.pos != compressed.len() || out.len() != expected_len {
        return Err("invalid_bgcode");
    }
    Ok(out)
}

/// Bounded RFC 1950 zlib inflation (`CMF`/`FLG` + raw RFC 1951 DEFLATE + big-endian Adler-32).
pub fn inflate_zlib_bounded(compressed: &[u8], expected_len: usize) -> Result<Vec<u8>> {
    if compressed.len() < 6 {
        return Err("invalid_bgcode");
    }
    let cmf = compressed[0];
    let flg = compressed[1];
    let header_word = (u16::from(cmf) << 8) | u16::from(flg);
    if (cmf & 0x0F) != 8 || (cmf >> 4) > 7 || !header_word.is_multiple_of(31) || (flg & 0x20) != 0 {
        return Err("invalid_bgcode");
    }
    let deflate_body = &compressed[2..compressed.len() - 4];
    let expected_adler = u32::from_be_bytes([
        compressed[compressed.len() - 4],
        compressed[compressed.len() - 3],
        compressed[compressed.len() - 2],
        compressed[compressed.len() - 1],
    ]);
    let out = inflate_raw_bounded(deflate_body, expected_len)?;
    if adler32(&out) != expected_adler {
        return Err("checksum_mismatch");
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Pure-Rust Heatshrink LZSS (`11_4` & `12_4`, MSB-first bitstream)
// ---------------------------------------------------------------------------

struct MsbBitReader<'a> {
    data: &'a [u8],
    byte_pos: usize,
    bit_pos: u8, // 0..8, where 0 is MSB (bit 7)
}

impl<'a> MsbBitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, byte_pos: 0, bit_pos: 0 }
    }

    #[inline]
    fn read_bits(&mut self, count: u8) -> Result<u32> {
        let mut acc = 0u32;
        for _ in 0..count {
            let byte = *self.data.get(self.byte_pos).ok_or("invalid_bgcode")?;
            let bit = (byte >> (7 - self.bit_pos)) & 1;
            acc = (acc << 1) | u32::from(bit);
            self.bit_pos += 1;
            if self.bit_pos == 8 {
                self.bit_pos = 0;
                self.byte_pos += 1;
            }
        }
        Ok(acc)
    }

    fn trailing_full_bytes(&self) -> usize {
        let consumed = if self.bit_pos == 0 {
            self.byte_pos
        } else {
            self.byte_pos + 1
        };
        self.data.len().saturating_sub(consumed)
    }
}

/// Bounded Heatshrink LZSS decoder (`window_bits` in {11, 12}, `lookahead_bits` = 4).
pub fn decode_heatshrink(
    compressed: &[u8],
    expected_len: usize,
    window_bits: u8,
    lookahead_bits: u8,
) -> Result<Vec<u8>> {
    if !(4..=15).contains(&window_bits) || !(3..=window_bits).contains(&lookahead_bits) {
        return Err("invalid_bgcode");
    }
    let mut reader = MsbBitReader::new(compressed);
    let mut out = Vec::with_capacity(expected_len.min(64 * 1024));
    while out.len() < expected_len {
        let tag = reader.read_bits(1)?;
        if tag == 1 {
            let lit = reader.read_bits(8)? as u8;
            out.push(lit);
        } else {
            let dist = (reader.read_bits(window_bits)? as usize) + 1;
            let len = (reader.read_bits(lookahead_bits)? as usize) + 1;
            if dist > out.len() {
                return Err("invalid_bgcode");
            }
            if out.len().checked_add(len).is_none_or(|t| t > expected_len) {
                return Err("resource_limit");
            }
            for _ in 0..len {
                let b = out[out.len() - dist];
                out.push(b);
            }
        }
    }
    if reader.trailing_full_bytes() != 0 {
        return Err("invalid_bgcode");
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Pure-Rust MeatPack Decoder (Standard + Comment-Skip + No-Spaces Mode)
// ---------------------------------------------------------------------------

#[inline]
fn meatpack_nibble_to_byte(nibble: u8, no_spaces: bool) -> u8 {
    match nibble {
        0 => b'0',
        1 => b'1',
        2 => b'2',
        3 => b'3',
        4 => b'4',
        5 => b'5',
        6 => b'6',
        7 => b'7',
        8 => b'8',
        9 => b'9',
        10 => b'.',
        11 => {
            if no_spaces {
                b'E'
            } else {
                b' '
            }
        }
        12 => b'\n',
        13 => b'G',
        14 => b'X',
        _ => 0,
    }
}

/// Decode a MeatPack byte stream with strict output capacity enforcement.
pub fn decode_meatpack(input: &[u8], max_output_bytes: usize) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len().min(max_output_bytes).min(64 * 1024));
    let mut packing = false;
    let mut no_spaces = false;
    let mut ff_count: u8 = 0;
    let mut expect_cmd = false;
    let mut pending_second: Option<u8> = None;
    let mut raw_passthrough_remaining: u8 = 0;

    let push_byte = |buf: &mut Vec<u8>, b: u8| -> Result<()> {
        if buf.len() >= max_output_bytes {
            return Err("resource_limit");
        }
        buf.push(b);
        Ok(())
    };

    for &c in input {
        if expect_cmd {
            expect_cmd = false;
            match c {
                MP_CMD_ENABLE_PACKING => packing = true,
                MP_CMD_DISABLE_PACKING => packing = false,
                MP_CMD_RESET_ALL => {
                    packing = false;
                    no_spaces = false;
                }
                MP_CMD_QUERY_CONFIG => {}
                MP_CMD_ENABLE_NO_SPACES => no_spaces = true,
                MP_CMD_DISABLE_NO_SPACES => no_spaces = false,
                _ => return Err("invalid_bgcode"),
            }
            continue;
        }
        if let Some(second_ch) = pending_second.take() {
            push_byte(&mut out, c)?;
            push_byte(&mut out, second_ch)?;
            continue;
        }
        if raw_passthrough_remaining > 0 {
            raw_passthrough_remaining -= 1;
            push_byte(&mut out, c)?;
            continue;
        }
        if c == MP_SIGNAL_BYTE {
            ff_count += 1;
            if ff_count == 2 {
                ff_count = 0;
                expect_cmd = true;
            }
            continue;
        }
        if ff_count == 1 {
            ff_count = 0;
            if packing {
                // Single 0xFF followed by non-0xFF in packing mode denotes TWO full-width raw bytes.
                push_byte(&mut out, c)?;
                raw_passthrough_remaining = 1;
                continue;
            }
            return Err("invalid_bgcode");
        }
        if !packing {
            push_byte(&mut out, c)?;
            continue;
        }
        let lo = c & 0x0F;
        let hi = (c >> 4) & 0x0F;
        match (lo == MP_FULL_WIDTH_NIBBLE, hi == MP_FULL_WIDTH_NIBBLE) {
            (false, false) => {
                push_byte(&mut out, meatpack_nibble_to_byte(lo, no_spaces))?;
                push_byte(&mut out, meatpack_nibble_to_byte(hi, no_spaces))?;
            }
            (false, true) => {
                push_byte(&mut out, meatpack_nibble_to_byte(lo, no_spaces))?;
                raw_passthrough_remaining = 1;
            }
            (true, false) => {
                pending_second = Some(meatpack_nibble_to_byte(hi, no_spaces));
            }
            (true, true) => {
                // Unreachable since c == 0xFF is intercepted above.
                return Err("invalid_bgcode");
            }
        }
    }

    if expect_cmd || ff_count != 0 || pending_second.is_some() || raw_passthrough_remaining != 0 {
        return Err("invalid_bgcode");
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Deterministic Clean-Room Encoders (for lossless round-trip verification & tests)
// ---------------------------------------------------------------------------

struct LsbBitWriter {
    out: Vec<u8>,
    buf: u64,
    bits: u32,
}

impl LsbBitWriter {
    fn new() -> Self {
        Self { out: Vec::new(), buf: 0, bits: 0 }
    }

    #[inline]
    fn write_lsb(&mut self, val: u32, n: u32) {
        self.buf |= u64::from(val) << self.bits;
        self.bits += n;
        while self.bits >= 8 {
            self.out.push((self.buf & 0xFF) as u8);
            self.buf >>= 8;
            self.bits -= 8;
        }
    }

    #[inline]
    fn write_huffman_msb(&mut self, code: u32, len: u32) {
        for i in (0..len).rev() {
            self.write_lsb((code >> i) & 1, 1);
        }
    }

    fn finish(mut self) -> Vec<u8> {
        if self.bits > 0 {
            self.out.push((self.buf & 0xFF) as u8);
        }
        self.out
    }
}

fn write_fixed_litlen(w: &mut LsbBitWriter, sym: u16) {
    match sym {
        0..=143 => w.write_huffman_msb(0x30 + u32::from(sym), 8),
        144..=255 => w.write_huffman_msb(0x190 + u32::from(sym - 144), 9),
        256..=279 => w.write_huffman_msb(u32::from(sym - 256), 7),
        280..=287 => w.write_huffman_msb(0xC0 + u32::from(sym - 280), 8),
        _ => unreachable!(),
    }
}

/// Deterministic pure-Rust RFC 1950 zlib compressor using RFC 1951 fixed Huffman + LZ77 matches.
pub fn encode_deflate_zlib(input: &[u8]) -> Vec<u8> {
    let mut w = LsbBitWriter::new();
    // BFINAL=1, BTYPE=01 (fixed Huffman)
    w.write_lsb(1, 1);
    w.write_lsb(1, 2);

    let mut pos = 0usize;
    while pos < input.len() {
        let mut best_len = 0usize;
        let mut best_dist = 0usize;
        let win_start = pos.saturating_sub(4096);
        let max_len = (input.len() - pos).min(258);
        if max_len >= 3 {
            let mut cand = pos;
            let mut probes = 0usize;
            while cand > win_start && probes < 256 {
                cand -= 1;
                probes += 1;
                if input[cand] == input[pos]
                    && input[cand + 1] == input[pos + 1]
                    && input[cand + 2] == input[pos + 2]
                {
                    let mut mlen = 3usize;
                    while mlen < max_len && input[cand + mlen] == input[pos + mlen] {
                        mlen += 1;
                    }
                    if mlen > best_len {
                        best_len = mlen;
                        best_dist = pos - cand;
                        if best_len == max_len {
                            break;
                        }
                    }
                }
            }
        }
        if best_len >= 3 {
            let lidx = DEFLATE_LEN_BASE
                .iter()
                .rposition(|&b| b <= best_len)
                .unwrap();
            write_fixed_litlen(&mut w, 257 + lidx as u16);
            if DEFLATE_LEN_EXTRA[lidx] > 0 {
                w.write_lsb((best_len - DEFLATE_LEN_BASE[lidx]) as u32, DEFLATE_LEN_EXTRA[lidx]);
            }
            let didx = DEFLATE_DIST_BASE
                .iter()
                .rposition(|&b| b <= best_dist)
                .unwrap();
            w.write_huffman_msb(didx as u32, 5);
            if DEFLATE_DIST_EXTRA[didx] > 0 {
                w.write_lsb(
                    (best_dist - DEFLATE_DIST_BASE[didx]) as u32,
                    DEFLATE_DIST_EXTRA[didx],
                );
            }
            pos += best_len;
        } else {
            write_fixed_litlen(&mut w, u16::from(input[pos]));
            pos += 1;
        }
    }
    write_fixed_litlen(&mut w, 256);
    let raw_deflate = w.finish();

    let mut out = Vec::with_capacity(2 + raw_deflate.len() + 4);
    out.push(0x78); // CMF: CM=8, CINFO=7 (32K window)
    out.push(0x9C); // FLG: FCHECK satisfies (0x789C % 31 == 0), FDICT=0
    out.extend_from_slice(&raw_deflate);
    out.extend_from_slice(&adler32(input).to_be_bytes());
    out
}

struct MsbBitWriter {
    out: Vec<u8>,
    cur: u8,
    bits: u8,
}

impl MsbBitWriter {
    fn new() -> Self {
        Self { out: Vec::new(), cur: 0, bits: 0 }
    }

    #[inline]
    fn write_bits(&mut self, val: u32, count: u8) {
        for i in (0..count).rev() {
            let bit = ((val >> i) & 1) as u8;
            self.cur = (self.cur << 1) | bit;
            self.bits += 1;
            if self.bits == 8 {
                self.out.push(self.cur);
                self.cur = 0;
                self.bits = 0;
            }
        }
    }

    fn finish(mut self) -> Vec<u8> {
        if self.bits > 0 {
            self.out.push(self.cur << (8 - self.bits));
        }
        self.out
    }
}

/// Deterministic pure-Rust Heatshrink LZSS encoder (`window_bits` = 11 or 12, `lookahead_bits` = 4).
pub fn encode_heatshrink(input: &[u8], window_bits: u8, lookahead_bits: u8) -> Vec<u8> {
    let max_win = 1usize << window_bits;
    let max_look = 1usize << lookahead_bits;
    let mut w = MsbBitWriter::new();
    let mut pos = 0usize;
    while pos < input.len() {
        let win_start = pos.saturating_sub(max_win);
        let max_len = (input.len() - pos).min(max_look);
        let mut best_len = 0usize;
        let mut best_dist = 0usize;
        if max_len >= 3 {
            let mut cand = pos;
            let mut probes = 0usize;
            while cand > win_start && probes < 256 {
                cand -= 1;
                probes += 1;
                if input[cand] == input[pos] && input[cand + 1] == input[pos + 1] {
                    let mut mlen = 2usize;
                    while mlen < max_len && input[cand + mlen] == input[pos + mlen] {
                        mlen += 1;
                    }
                    if mlen > best_len {
                        best_len = mlen;
                        best_dist = pos - cand;
                        if best_len == max_len {
                            break;
                        }
                    }
                }
            }
        }
        if best_len >= 3 {
            w.write_bits(0, 1);
            w.write_bits((best_dist - 1) as u32, window_bits);
            w.write_bits((best_len - 1) as u32, lookahead_bits);
            pos += best_len;
        } else {
            w.write_bits(1, 1);
            w.write_bits(u32::from(input[pos]), 8);
            pos += 1;
        }
    }
    w.finish()
}

#[inline]
fn byte_to_meatpack_nibble(b: u8, no_spaces: bool) -> Option<u8> {
    match b {
        b'0' => Some(0),
        b'1' => Some(1),
        b'2' => Some(2),
        b'3' => Some(3),
        b'4' => Some(4),
        b'5' => Some(5),
        b'6' => Some(6),
        b'7' => Some(7),
        b'8' => Some(8),
        b'9' => Some(9),
        b'.' => Some(10),
        b' ' if !no_spaces => Some(11),
        b'E' if no_spaces => Some(11),
        b'\n' => Some(12),
        b'G' => Some(13),
        b'X' => Some(14),
        _ => None,
    }
}

fn emit_meatpack_packed_slice(out: &mut Vec<u8>, bytes: &[u8], no_spaces: bool) {
    let (pairs, rem) = bytes.as_chunks::<2>();
    for &[c1, c2] in pairs {
        match (
            byte_to_meatpack_nibble(c1, no_spaces),
            byte_to_meatpack_nibble(c2, no_spaces),
        ) {
            (Some(n1), Some(n2)) => out.push(n1 | (n2 << 4)),
            (Some(n1), None) => {
                out.push(n1 | (MP_FULL_WIDTH_NIBBLE << 4));
                out.push(c2);
            }
            (None, Some(n2)) => {
                out.push(MP_FULL_WIDTH_NIBBLE | (n2 << 4));
                out.push(c1);
            }
            (None, None) => {
                out.push(MP_SIGNAL_BYTE);
                out.push(c1);
                out.push(c2);
            }
        }
    }
    if let [last] = rem {
        out.extend_from_slice(&[MP_SIGNAL_BYTE, MP_SIGNAL_BYTE, MP_CMD_DISABLE_PACKING]);
        out.push(*last);
        out.extend_from_slice(&[MP_SIGNAL_BYTE, MP_SIGNAL_BYTE, MP_CMD_ENABLE_PACKING]);
    }
}

/// Deterministic MeatPack encoder supporting both standard comment-skip (`pack_comments = false`)
/// and comment-packed (`pack_comments = true`) modes, with optional `no_spaces` (`0xF7`) mode.
pub fn encode_meatpack(text: &str, pack_comments: bool, no_spaces: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    if no_spaces {
        out.extend_from_slice(&[MP_SIGNAL_BYTE, MP_SIGNAL_BYTE, MP_CMD_ENABLE_NO_SPACES]);
    }
    out.extend_from_slice(&[MP_SIGNAL_BYTE, MP_SIGNAL_BYTE, MP_CMD_ENABLE_PACKING]);
    if pack_comments {
        emit_meatpack_packed_slice(&mut out, text.as_bytes(), no_spaces);
    } else {
        for segment in text.split_inclusive('\n') {
            if let Some(semi) = segment.find(';') {
                emit_meatpack_packed_slice(&mut out, &segment.as_bytes()[..semi], no_spaces);
                out.extend_from_slice(&[MP_SIGNAL_BYTE, MP_SIGNAL_BYTE, MP_CMD_DISABLE_PACKING]);
                out.extend_from_slice(&segment.as_bytes()[semi..]);
                out.extend_from_slice(&[MP_SIGNAL_BYTE, MP_SIGNAL_BYTE, MP_CMD_ENABLE_PACKING]);
            } else {
                emit_meatpack_packed_slice(&mut out, segment.as_bytes(), no_spaces);
            }
        }
    }
    out
}

#[derive(Clone, Debug)]
pub enum EncodeBlock<'a> {
    FileMetadata {
        compression: Compression,
        entries: &'a [(&'a str, &'a str)],
    },
    PrinterMetadata {
        compression: Compression,
        entries: &'a [(&'a str, &'a str)],
    },
    PrintMetadata {
        compression: Compression,
        entries: &'a [(&'a str, &'a str)],
    },
    SlicerMetadata {
        compression: Compression,
        entries: &'a [(&'a str, &'a str)],
    },
    Thumbnail {
        compression: Compression,
        format: ThumbnailFormat,
        width: u16,
        height: u16,
        data: &'a [u8],
    },
    GCode {
        compression: Compression,
        encoding: GCodeEncoding,
        no_spaces: bool,
        text: &'a str,
    },
}

fn format_ini(entries: &[(&str, &str)]) -> Vec<u8> {
    let mut out = String::new();
    for (k, v) in entries {
        out.push_str(k);
        out.push('=');
        out.push_str(v);
        out.push('\n');
    }
    out.into_bytes()
}

fn compress_payload(raw: &[u8], compression: Compression) -> Vec<u8> {
    match compression {
        Compression::None => raw.to_vec(),
        Compression::Deflate => encode_deflate_zlib(raw),
        Compression::Heatshrink11_4 => encode_heatshrink(raw, 11, 4),
        Compression::Heatshrink12_4 => encode_heatshrink(raw, 12, 4),
    }
}

/// Deterministic `bgcode` Format v1 container encoder for lossless round-trip verification.
pub fn encode_bgcode(checksum_type: ChecksumType, blocks: &[EncodeBlock<'_>]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&MAGIC);
    out.extend_from_slice(&FORMAT_VERSION_1.to_le_bytes());
    out.extend_from_slice(&(checksum_type as u16).to_le_bytes());

    for block in blocks {
        let block_start = out.len();
        let (block_type, compression, params, uncompressed): (
            BlockType,
            Compression,
            Vec<u8>,
            Vec<u8>,
        ) = match block {
            EncodeBlock::FileMetadata { compression, entries } => (
                BlockType::FileMetadata,
                *compression,
                (MetadataEncoding::Ini as u16).to_le_bytes().to_vec(),
                format_ini(entries),
            ),
            EncodeBlock::PrinterMetadata { compression, entries } => (
                BlockType::PrinterMetadata,
                *compression,
                (MetadataEncoding::Ini as u16).to_le_bytes().to_vec(),
                format_ini(entries),
            ),
            EncodeBlock::PrintMetadata { compression, entries } => (
                BlockType::PrintMetadata,
                *compression,
                (MetadataEncoding::Ini as u16).to_le_bytes().to_vec(),
                format_ini(entries),
            ),
            EncodeBlock::SlicerMetadata { compression, entries } => (
                BlockType::SlicerMetadata,
                *compression,
                (MetadataEncoding::Ini as u16).to_le_bytes().to_vec(),
                format_ini(entries),
            ),
            EncodeBlock::Thumbnail { compression, format, width, height, data } => {
                let mut p = Vec::with_capacity(6);
                p.extend_from_slice(&(*format as u16).to_le_bytes());
                p.extend_from_slice(&width.to_le_bytes());
                p.extend_from_slice(&height.to_le_bytes());
                (BlockType::Thumbnail, *compression, p, data.to_vec())
            }
            EncodeBlock::GCode { compression, encoding, no_spaces, text } => {
                let encoded = match encoding {
                    GCodeEncoding::None => text.as_bytes().to_vec(),
                    GCodeEncoding::MeatPack => encode_meatpack(text, false, *no_spaces),
                    GCodeEncoding::MeatPackComments => encode_meatpack(text, true, *no_spaces),
                };
                (
                    BlockType::GCode,
                    *compression,
                    (*encoding as u16).to_le_bytes().to_vec(),
                    encoded,
                )
            }
        };

        let payload = compress_payload(&uncompressed, compression);
        out.extend_from_slice(&(block_type as u16).to_le_bytes());
        out.extend_from_slice(&(compression as u16).to_le_bytes());
        out.extend_from_slice(&(uncompressed.len() as u32).to_le_bytes());
        if compression != Compression::None {
            out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        }
        out.extend_from_slice(&params);
        out.extend_from_slice(&payload);

        if checksum_type == ChecksumType::Crc32 {
            let crc = archive::crc32(&out[block_start..]);
            out.extend_from_slice(&crc.to_le_bytes());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_bgcode_single_gcode_block(
        compression: Compression,
        encoding: GCodeEncoding,
        raw_payload: &[u8],
    ) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&MAGIC);
        out.extend_from_slice(&FORMAT_VERSION_1.to_le_bytes());
        out.extend_from_slice(&(ChecksumType::Crc32 as u16).to_le_bytes());

        let block_start = out.len();
        let stored = compress_payload(raw_payload, compression);
        out.extend_from_slice(&(BlockType::GCode as u16).to_le_bytes());
        out.extend_from_slice(&(compression as u16).to_le_bytes());
        out.extend_from_slice(&(raw_payload.len() as u32).to_le_bytes());
        if compression != Compression::None {
            out.extend_from_slice(&(stored.len() as u32).to_le_bytes());
        }
        out.extend_from_slice(&(encoding as u16).to_le_bytes());
        out.extend_from_slice(&stored);
        let crc = archive::crc32(&out[block_start..]);
        out.extend_from_slice(&crc.to_le_bytes());
        out
    }

    #[test]
    fn meatpack_spec_golden_byte_vectors_decode_and_reject_obsolete_opcodes() {
        // Exact Scott Mudge / Prusa libbgcode opcodes:
        // EnablePacking = 0xFB, DisablePacking = 0xFA, ResetAll = 0xF9, QueryConfig = 0xF8,
        // EnableNoSpaces = 0xF7, DisableNoSpaces = 0xF6.
        //
        // Hand-assembled golden MeatPack stream for:
        //   "G1 X10.5\n;cmt\nG1E2.0\n"
        // Nibble table:
        //   0..9 -> '0'..'9', 10 -> '.', 11 -> ' ' (or 'E' in no-spaces), 12 -> '\n', 13 -> 'G', 14 -> 'X', 15 -> raw
        let golden_mp: Vec<u8> = vec![
            0xFF, 0xFF, 0xF8, // QueryConfig (no-op)
            0xFF, 0xFF, 0xFB, // EnablePacking
            0x1D,             // ('G'=13, '1'=1)
            0xEB,             // (' '=11, 'X'=14)
            0x01,             // ('1'=1,  '0'=0)
            0x5A,             // ('.'=10, '5'=5)
            0xFF, 0xFF, 0xFA, // DisablePacking (comment passthrough)
            b'\n', b';', b'c', b'm', b't', b'\n',
            0xFF, 0xFF, 0xF7, // EnableNoSpaces (nibble 11 -> 'E')
            0xFF, 0xFF, 0xFB, // EnablePacking
            0x1D,             // ('G'=13, '1'=1)
            0x2B,             // ('E'=11, '2'=2)
            0x0A,             // ('.'=10, '0'=0)
            0xFF, 0xFF, 0xF9, // ResetAll (disables packing + no-spaces)
            b'\n',
        ];
        let decoded = decode_meatpack(&golden_mp, 4096).unwrap();
        assert_eq!(decoded, b"G1 X10.5\n;cmt\nG1E2.0\n");

        // Wrap the exact golden spec MeatPack bytes inside both raw and Deflate .bgcode containers.
        let bg_raw = build_bgcode_single_gcode_block(
            Compression::None,
            GCodeEncoding::MeatPack,
            &golden_mp,
        );
        let f_raw = decode_with_options(
            &bg_raw,
            DecodeOptions { max_uncompressed_bytes: 4096, max_blocks: 16, require_crc32: true },
        )
        .unwrap();
        assert_eq!(f_raw.gcode(), "G1 X10.5\n;cmt\nG1E2.0\n");

        let bg_deflate = build_bgcode_single_gcode_block(
            Compression::Deflate,
            GCodeEncoding::MeatPack,
            &golden_mp,
        );
        let f_deflate = decode_with_options(
            &bg_deflate,
            DecodeOptions { max_uncompressed_bytes: 4096, max_blocks: 16, require_crc32: true },
        )
        .unwrap();
        assert_eq!(f_deflate.gcode(), "G1 X10.5\n;cmt\nG1E2.0\n");

        // Verify our own encoder emits spec 0xFB (EnablePacking) and 0xFA (DisablePacking),
        // NOT the old inverted opcodes!
        let enc = encode_meatpack("G1 X10.0 ; comment\n", false, false);
        assert_eq!(&enc[0..3], &[0xFF, 0xFF, 0xFB]);
        assert!(enc.windows(3).any(|w| w == [0xFF, 0xFF, 0xFA]));
        assert_eq!(decode_meatpack(&enc, 4096).unwrap(), b"G1 X10.0 ; comment\n");

        // Reject bogus/obsolete opcodes 0xFC and 0xFD fail-closed.
        assert_eq!(decode_meatpack(&[0xFF, 0xFF, 0xFC], 64), Err("invalid_bgcode"));
        assert_eq!(decode_meatpack(&[0xFF, 0xFF, 0xFD], 64), Err("invalid_bgcode"));
    }
}
