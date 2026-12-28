//! Pure-Rust Tier-1 Apache Arrow IPC Stream (`application/vnd.apache.arrow.stream`)
//! encoder and verifier using V5 Flatbuffers and 64-byte aligned little-endian buffers.
//!
//! Zero external crates and `#![forbid(unsafe_code)]`. Emits streams natively readable by
//! standard Apache Arrow IPC readers (`pyarrow.ipc.open_stream`, DuckDB, Polars, `arrow-rs`)
//! for Hiram's five typed geometry/simulation schemas:
//! - `mesh.vertices.v1`
//! - `mesh.triangles.v1`
//! - `tridexel.v1`
//! - `voxels.v1`
//! - `motion.v1`
use crate::Result;
use serde_json::Value;
use std::collections::BTreeMap;

/// Official MIME media type for Apache Arrow IPC Stream format.
pub const ARROW_STREAM_MEDIA_TYPE: &str = "application/vnd.apache.arrow.stream";

/// Arrow IPC continuation marker preceding every encapsulated message and EOS.
pub const ARROW_CONTINUATION_MARKER: [u8; 4] = [0xFF, 0xFF, 0xFF, 0xFF];

/// Arrow IPC End-of-Stream (EOS) marker (`0xFFFFFFFF` + `0i32`).
pub const ARROW_EOS_MARKER: [u8; 8] = [0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00];

/// Arrow MetadataVersion::V5 discriminant (`Schema.fbs` / `Message.fbs`).
pub const ARROW_METADATA_VERSION_V5: i16 = 4;

/// Mandatory buffer alignment inside Arrow IPC RecordBatch bodies.
pub const ARROW_BUFFER_ALIGNMENT: usize = 64;

const MSG_HEADER_SCHEMA: u8 = 1;
const MSG_HEADER_RECORD_BATCH: u8 = 3;

const ARROW_TYPE_INT: u8 = 2;
const ARROW_TYPE_FLOATING_POINT: u8 = 3;
const ARROW_TYPE_UTF8: u8 = 5;

const PRECISION_SINGLE: i16 = 1;
const PRECISION_DOUBLE: i16 = 2;

/// Hiram's five Tier-1 typed Arrow Flight geometry/simulation schemas.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FlightSchemaKind {
    MeshVerticesV1,
    MeshTrianglesV1,
    TridexelV1,
    VoxelsV1,
    MotionV1,
}

impl FlightSchemaKind {
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "mesh.vertices.v1" => Some(Self::MeshVerticesV1),
            "mesh.triangles.v1" => Some(Self::MeshTrianglesV1),
            "tridexel.v1" => Some(Self::TridexelV1),
            "voxels.v1" => Some(Self::VoxelsV1),
            "motion.v1" => Some(Self::MotionV1),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::MeshVerticesV1 => "mesh.vertices.v1",
            Self::MeshTrianglesV1 => "mesh.triangles.v1",
            Self::TridexelV1 => "tridexel.v1",
            Self::VoxelsV1 => "voxels.v1",
            Self::MotionV1 => "motion.v1",
        }
    }

    pub fn all() -> &'static [Self] {
        &[
            Self::MeshVerticesV1,
            Self::MeshTrianglesV1,
            Self::TridexelV1,
            Self::VoxelsV1,
            Self::MotionV1,
        ]
    }

    pub fn schema(self, custom_metadata: BTreeMap<String, String>) -> ArrowSchema {
        let mut metadata = custom_metadata;
        metadata.insert("hiram.schema".into(), self.as_str().into());
        let fields = match self {
            Self::MeshVerticesV1 => vec![
                ArrowField::new("vertex_index", ArrowDataType::UInt32, false),
                ArrowField::new("x", ArrowDataType::Float32, false),
                ArrowField::new("y", ArrowDataType::Float32, false),
                ArrowField::new("z", ArrowDataType::Float32, false),
            ],
            Self::MeshTrianglesV1 => vec![
                ArrowField::new("triangle_index", ArrowDataType::UInt32, false),
                ArrowField::new("v0", ArrowDataType::UInt32, false),
                ArrowField::new("v1", ArrowDataType::UInt32, false),
                ArrowField::new("v2", ArrowDataType::UInt32, false),
                ArrowField::new("face_id", ArrowDataType::Int32, false),
            ],
            Self::TridexelV1 => vec![
                ArrowField::new("axis", ArrowDataType::UInt8, false),
                ArrowField::new("i", ArrowDataType::UInt32, false),
                ArrowField::new("j", ArrowDataType::UInt32, false),
                ArrowField::new("z_lo_10nm", ArrowDataType::Int64, false),
                ArrowField::new("z_hi_10nm", ArrowDataType::Int64, false),
                ArrowField::new("seg_id", ArrowDataType::UInt32, false),
            ],
            Self::VoxelsV1 => vec![
                ArrowField::new("ix", ArrowDataType::Int32, false),
                ArrowField::new("iy", ArrowDataType::Int32, false),
                ArrowField::new("iz", ArrowDataType::Int32, false),
                ArrowField::new("value", ArrowDataType::Float32, false),
                ArrowField::new("flags", ArrowDataType::UInt32, false),
            ],
            Self::MotionV1 => vec![
                ArrowField::new("segment_index", ArrowDataType::UInt32, false),
                ArrowField::new("line", ArrowDataType::UInt32, false),
                ArrowField::new("kind", ArrowDataType::Utf8, false),
                ArrowField::new("x0", ArrowDataType::Float64, false),
                ArrowField::new("y0", ArrowDataType::Float64, false),
                ArrowField::new("z0", ArrowDataType::Float64, false),
                ArrowField::new("x1", ArrowDataType::Float64, false),
                ArrowField::new("y1", ArrowDataType::Float64, false),
                ArrowField::new("z1", ArrowDataType::Float64, false),
                ArrowField::new("feed_mm_min", ArrowDataType::Float64, false),
            ],
        };
        ArrowSchema { fields, metadata }
    }
}

/// Supported Arrow column types for Tier-1 schemas.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArrowDataType {
    UInt8,
    Int32,
    UInt32,
    Int64,
    UInt64,
    Float32,
    Float64,
    Utf8,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArrowField {
    pub name: String,
    pub data_type: ArrowDataType,
    pub nullable: bool,
}

impl ArrowField {
    pub fn new(name: impl Into<String>, data_type: ArrowDataType, nullable: bool) -> Self {
        Self { name: name.into(), data_type, nullable }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArrowSchema {
    pub fields: Vec<ArrowField>,
    pub metadata: BTreeMap<String, String>,
}

/// Columnar array data for one field in a `RecordBatch`.
#[derive(Clone, Debug, PartialEq)]
pub enum ArrowArray {
    UInt8(Vec<u8>),
    Int32(Vec<i32>),
    UInt32(Vec<u32>),
    Int64(Vec<i64>),
    UInt64(Vec<u64>),
    Float32(Vec<f32>),
    Float64(Vec<f64>),
    Utf8(Vec<String>),
}

impl ArrowArray {
    pub fn len(&self) -> usize {
        match self {
            Self::UInt8(v) => v.len(),
            Self::Int32(v) => v.len(),
            Self::UInt32(v) => v.len(),
            Self::Int64(v) => v.len(),
            Self::UInt64(v) => v.len(),
            Self::Float32(v) => v.len(),
            Self::Float64(v) => v.len(),
            Self::Utf8(v) => v.len(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn data_type(&self) -> ArrowDataType {
        match self {
            Self::UInt8(_) => ArrowDataType::UInt8,
            Self::Int32(_) => ArrowDataType::Int32,
            Self::UInt32(_) => ArrowDataType::UInt32,
            Self::Int64(_) => ArrowDataType::Int64,
            Self::UInt64(_) => ArrowDataType::UInt64,
            Self::Float32(_) => ArrowDataType::Float32,
            Self::Float64(_) => ArrowDataType::Float64,
            Self::Utf8(_) => ArrowDataType::Utf8,
        }
    }

    pub fn estimated_bytes(&self) -> usize {
        match self {
            Self::UInt8(v) => v.len(),
            Self::Int32(v) => v.len() * 4,
            Self::UInt32(v) => v.len() * 4,
            Self::Int64(v) => v.len() * 8,
            Self::UInt64(v) => v.len() * 8,
            Self::Float32(v) => v.len() * 4,
            Self::Float64(v) => v.len() * 8,
            Self::Utf8(v) => (v.len() + 1) * 4 + v.iter().map(String::len).sum::<usize>(),
        }
    }
}

/// Validated columnar batch matching an `ArrowSchema`.
#[derive(Clone, Debug, PartialEq)]
pub struct ArrowRecordBatch {
    pub num_rows: usize,
    pub columns: Vec<ArrowArray>,
}

impl ArrowRecordBatch {
    pub fn new(schema: &ArrowSchema, columns: Vec<ArrowArray>) -> Result<Self> {
        if columns.len() != schema.fields.len() {
            return Err("schema_mismatch");
        }
        let num_rows = columns.first().map(ArrowArray::len).unwrap_or(0);
        for (field, col) in schema.fields.iter().zip(columns.iter()) {
            if col.data_type() != field.data_type || col.len() != num_rows {
                return Err("schema_mismatch");
            }
        }
        Ok(Self { num_rows, columns })
    }
}

/// Typed rows for `mesh.vertices.v1`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct MeshVertexRow {
    pub vertex_index: u32,
    pub x: f32,
    pub y: f32,
    pub z: f32,
}

/// Typed rows for `mesh.triangles.v1`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MeshTriangleRow {
    pub triangle_index: u32,
    pub v0: u32,
    pub v1: u32,
    pub v2: u32,
    pub face_id: i32,
}

/// Typed rows for `tridexel.v1`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TridexelRow {
    pub axis: u8,
    pub i: u32,
    pub j: u32,
    pub z_lo_10nm: i64,
    pub z_hi_10nm: i64,
    pub seg_id: u32,
}

/// Typed rows for `voxels.v1`.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct VoxelRow {
    pub ix: i32,
    pub iy: i32,
    pub iz: i32,
    pub value: f32,
    pub flags: u32,
}

/// Typed rows for `motion.v1`.
#[derive(Clone, Debug, PartialEq)]
pub struct MotionRow {
    pub segment_index: u32,
    pub line: u32,
    pub kind: String,
    pub x0: f64,
    pub y0: f64,
    pub z0: f64,
    pub x1: f64,
    pub y1: f64,
    pub z1: f64,
    pub feed_mm_min: f64,
}

pub fn build_mesh_vertices_batch(rows: &[MeshVertexRow]) -> ArrowRecordBatch {
    let mut idx = Vec::with_capacity(rows.len());
    let mut xs = Vec::with_capacity(rows.len());
    let mut ys = Vec::with_capacity(rows.len());
    let mut zs = Vec::with_capacity(rows.len());
    for r in rows {
        idx.push(r.vertex_index);
        xs.push(r.x);
        ys.push(r.y);
        zs.push(r.z);
    }
    ArrowRecordBatch {
        num_rows: rows.len(),
        columns: vec![
            ArrowArray::UInt32(idx),
            ArrowArray::Float32(xs),
            ArrowArray::Float32(ys),
            ArrowArray::Float32(zs),
        ],
    }
}

pub fn build_mesh_triangles_batch(rows: &[MeshTriangleRow]) -> ArrowRecordBatch {
    let mut idx = Vec::with_capacity(rows.len());
    let mut v0 = Vec::with_capacity(rows.len());
    let mut v1 = Vec::with_capacity(rows.len());
    let mut v2 = Vec::with_capacity(rows.len());
    let mut face = Vec::with_capacity(rows.len());
    for r in rows {
        idx.push(r.triangle_index);
        v0.push(r.v0);
        v1.push(r.v1);
        v2.push(r.v2);
        face.push(r.face_id);
    }
    ArrowRecordBatch {
        num_rows: rows.len(),
        columns: vec![
            ArrowArray::UInt32(idx),
            ArrowArray::UInt32(v0),
            ArrowArray::UInt32(v1),
            ArrowArray::UInt32(v2),
            ArrowArray::Int32(face),
        ],
    }
}

pub fn build_tridexel_batch(rows: &[TridexelRow]) -> ArrowRecordBatch {
    let mut axis = Vec::with_capacity(rows.len());
    let mut ii = Vec::with_capacity(rows.len());
    let mut jj = Vec::with_capacity(rows.len());
    let mut z_lo = Vec::with_capacity(rows.len());
    let mut z_hi = Vec::with_capacity(rows.len());
    let mut seg = Vec::with_capacity(rows.len());
    for r in rows {
        axis.push(r.axis);
        ii.push(r.i);
        jj.push(r.j);
        z_lo.push(r.z_lo_10nm);
        z_hi.push(r.z_hi_10nm);
        seg.push(r.seg_id);
    }
    ArrowRecordBatch {
        num_rows: rows.len(),
        columns: vec![
            ArrowArray::UInt8(axis),
            ArrowArray::UInt32(ii),
            ArrowArray::UInt32(jj),
            ArrowArray::Int64(z_lo),
            ArrowArray::Int64(z_hi),
            ArrowArray::UInt32(seg),
        ],
    }
}

pub fn build_voxels_batch(rows: &[VoxelRow]) -> ArrowRecordBatch {
    let mut ix = Vec::with_capacity(rows.len());
    let mut iy = Vec::with_capacity(rows.len());
    let mut iz = Vec::with_capacity(rows.len());
    let mut val = Vec::with_capacity(rows.len());
    let mut flags = Vec::with_capacity(rows.len());
    for r in rows {
        ix.push(r.ix);
        iy.push(r.iy);
        iz.push(r.iz);
        val.push(r.value);
        flags.push(r.flags);
    }
    ArrowRecordBatch {
        num_rows: rows.len(),
        columns: vec![
            ArrowArray::Int32(ix),
            ArrowArray::Int32(iy),
            ArrowArray::Int32(iz),
            ArrowArray::Float32(val),
            ArrowArray::UInt32(flags),
        ],
    }
}

pub fn build_motion_batch(rows: &[MotionRow]) -> ArrowRecordBatch {
    let mut seg = Vec::with_capacity(rows.len());
    let mut line = Vec::with_capacity(rows.len());
    let mut kind = Vec::with_capacity(rows.len());
    let mut x0 = Vec::with_capacity(rows.len());
    let mut y0 = Vec::with_capacity(rows.len());
    let mut z0 = Vec::with_capacity(rows.len());
    let mut x1 = Vec::with_capacity(rows.len());
    let mut y1 = Vec::with_capacity(rows.len());
    let mut z1 = Vec::with_capacity(rows.len());
    let mut feed = Vec::with_capacity(rows.len());
    for r in rows {
        seg.push(r.segment_index);
        line.push(r.line);
        kind.push(r.kind.clone());
        x0.push(r.x0);
        y0.push(r.y0);
        z0.push(r.z0);
        x1.push(r.x1);
        y1.push(r.y1);
        z1.push(r.z1);
        feed.push(r.feed_mm_min);
    }
    ArrowRecordBatch {
        num_rows: rows.len(),
        columns: vec![
            ArrowArray::UInt32(seg),
            ArrowArray::UInt32(line),
            ArrowArray::Utf8(kind),
            ArrowArray::Float64(x0),
            ArrowArray::Float64(y0),
            ArrowArray::Float64(z0),
            ArrowArray::Float64(x1),
            ArrowArray::Float64(y1),
            ArrowArray::Float64(z1),
            ArrowArray::Float64(feed),
        ],
    }
}

/// Minimal back-to-front Flatbuffers binary builder (`#![forbid(unsafe_code)]`).
struct FbBuilder {
    buf: Vec<u8>,
    head: usize,
}

struct TableBuild {
    end_pos: usize,
    fields: Vec<Option<usize>>,
}

impl FbBuilder {
    fn new(cap: usize) -> Self {
        let size = cap.max(256);
        Self { buf: vec![0u8; size], head: size }
    }

    fn pos(&self) -> usize {
        self.buf.len() - self.head
    }

    fn ensure(&mut self, needed: usize) {
        if self.head >= needed {
            return;
        }
        let used = self.pos();
        let new_len = (self.buf.len() * 2).max(used + needed + 256);
        let mut next = vec![0u8; new_len];
        let new_head = new_len - used;
        next[new_head..].copy_from_slice(&self.buf[self.head..]);
        self.buf = next;
        self.head = new_head;
    }

    fn align(&mut self, align: usize, extra: usize) {
        debug_assert!(align.is_power_of_two());
        let rem = (self.pos() + extra) & (align - 1);
        let pad = if rem == 0 { 0 } else { align - rem };
        if pad > 0 {
            self.ensure(pad);
            self.head -= pad;
            self.buf[self.head..self.head + pad].fill(0);
        }
    }

    fn push_bytes(&mut self, bytes: &[u8]) {
        self.ensure(bytes.len());
        self.head -= bytes.len();
        self.buf[self.head..self.head + bytes.len()].copy_from_slice(bytes);
    }

    fn push_u8(&mut self, v: u8) {
        self.push_bytes(&[v]);
    }

    fn push_u16(&mut self, v: u16) {
        self.align(2, 2);
        self.push_bytes(&v.to_le_bytes());
    }

    fn push_i16(&mut self, v: i16) {
        self.align(2, 2);
        self.push_bytes(&v.to_le_bytes());
    }

    fn push_u32(&mut self, v: u32) {
        self.align(4, 4);
        self.push_bytes(&v.to_le_bytes());
    }

    fn push_i32(&mut self, v: i32) {
        self.align(4, 4);
        self.push_bytes(&v.to_le_bytes());
    }

    fn push_i64(&mut self, v: i64) {
        self.align(8, 8);
        self.push_bytes(&v.to_le_bytes());
    }

    fn push_uoffset(&mut self, target_pos: usize) {
        self.align(4, 4);
        let rel = (self.pos() + 4) - target_pos;
        self.push_bytes(&(rel as u32).to_le_bytes());
    }

    fn create_string(&mut self, s: &str) -> usize {
        let bytes = s.as_bytes();
        self.align(4, bytes.len() + 1 + 4);
        self.push_u8(0);
        self.push_bytes(bytes);
        self.push_bytes(&(bytes.len() as u32).to_le_bytes());
        self.pos()
    }

    fn create_uoffset_vector(&mut self, targets: &[usize]) -> usize {
        self.align(4, 4 + targets.len() * 4);
        for &target in targets.iter().rev() {
            self.push_uoffset(target);
        }
        self.push_u32(targets.len() as u32);
        self.pos()
    }

    fn create_pair_i64_struct_vector(&mut self, pairs: &[(i64, i64)]) -> usize {
        // Each FieldNode / Buffer struct is 16 bytes, aligned to 8 bytes.
        let body_len = pairs.len() * 16;
        self.align(8, body_len);
        for &(a, b) in pairs.iter().rev() {
            self.push_bytes(&b.to_le_bytes());
            self.push_bytes(&a.to_le_bytes());
        }
        self.push_u32(pairs.len() as u32);
        self.pos()
    }

    fn start_table(&self, num_fields: usize) -> TableBuild {
        TableBuild { end_pos: self.pos(), fields: vec![None; num_fields] }
    }

    fn add_bool(&mut self, t: &mut TableBuild, slot: usize, val: bool) {
        if val {
            self.push_u8(1);
            t.fields[slot] = Some(self.pos());
        }
    }

    fn add_u8(&mut self, t: &mut TableBuild, slot: usize, val: u8) {
        if val != 0 {
            self.push_u8(val);
            t.fields[slot] = Some(self.pos());
        }
    }

    fn add_i16(&mut self, t: &mut TableBuild, slot: usize, val: i16) {
        if val != 0 {
            self.push_i16(val);
            t.fields[slot] = Some(self.pos());
        }
    }

    fn add_i32(&mut self, t: &mut TableBuild, slot: usize, val: i32) {
        if val != 0 {
            self.push_i32(val);
            t.fields[slot] = Some(self.pos());
        }
    }

    fn add_i64(&mut self, t: &mut TableBuild, slot: usize, val: i64) {
        if val != 0 {
            self.push_i64(val);
            t.fields[slot] = Some(self.pos());
        }
    }

    fn add_uoffset(&mut self, t: &mut TableBuild, slot: usize, target: usize) {
        self.push_uoffset(target);
        t.fields[slot] = Some(self.pos());
    }

    fn end_table(&mut self, t: TableBuild) -> usize {
        self.align(4, 4);
        self.push_i32(0); // placeholder for vtable soffset
        let table_start = self.pos();
        let table_size = (table_start - t.end_pos) as u16;
        let vtable_size = (4 + 2 * t.fields.len()) as u16;

        self.align(2, vtable_size as usize);
        for slot in t.fields.iter().rev() {
            let voff = match slot {
                Some(fpos) => (table_start - *fpos) as u16,
                None => 0u16,
            };
            self.push_u16(voff);
        }
        self.push_u16(table_size);
        self.push_u16(vtable_size);
        let vtable_start = self.pos();

        let soffset = (vtable_start as i32) - (table_start as i32);
        let table_idx = self.buf.len() - table_start;
        self.buf[table_idx..table_idx + 4].copy_from_slice(&soffset.to_le_bytes());
        table_start
    }

    fn finish(mut self, root_pos: usize) -> Vec<u8> {
        // Align final Flatbuffer size to a multiple of 8 bytes so root+metadata are 8B-aligned.
        self.align(8, 4);
        self.push_uoffset(root_pos);
        self.buf[self.head..].to_vec()
    }
}

fn write_key_values(fb: &mut FbBuilder, metadata: &BTreeMap<String, String>) -> Option<usize> {
    if metadata.is_empty() {
        return None;
    }
    let mut kv_offsets = Vec::with_capacity(metadata.len());
    for (k, v) in metadata {
        let k_off = fb.create_string(k);
        let v_off = fb.create_string(v);
        let mut t = fb.start_table(2);
        fb.add_uoffset(&mut t, 0, k_off);
        fb.add_uoffset(&mut t, 1, v_off);
        kv_offsets.push(fb.end_table(t));
    }
    Some(fb.create_uoffset_vector(&kv_offsets))
}

fn write_field(fb: &mut FbBuilder, field: &ArrowField) -> usize {
    let name_off = fb.create_string(&field.name);
    let children_off = fb.create_uoffset_vector(&[]);
    let (type_disc, type_off) = match field.data_type {
        ArrowDataType::UInt8 => {
            let mut t = fb.start_table(2);
            fb.add_i32(&mut t, 0, 8);
            fb.add_bool(&mut t, 1, false);
            (ARROW_TYPE_INT, fb.end_table(t))
        }
        ArrowDataType::Int32 => {
            let mut t = fb.start_table(2);
            fb.add_i32(&mut t, 0, 32);
            fb.add_bool(&mut t, 1, true);
            (ARROW_TYPE_INT, fb.end_table(t))
        }
        ArrowDataType::UInt32 => {
            let mut t = fb.start_table(2);
            fb.add_i32(&mut t, 0, 32);
            fb.add_bool(&mut t, 1, false);
            (ARROW_TYPE_INT, fb.end_table(t))
        }
        ArrowDataType::Int64 => {
            let mut t = fb.start_table(2);
            fb.add_i32(&mut t, 0, 64);
            fb.add_bool(&mut t, 1, true);
            (ARROW_TYPE_INT, fb.end_table(t))
        }
        ArrowDataType::UInt64 => {
            let mut t = fb.start_table(2);
            fb.add_i32(&mut t, 0, 64);
            fb.add_bool(&mut t, 1, false);
            (ARROW_TYPE_INT, fb.end_table(t))
        }
        ArrowDataType::Float32 => {
            let mut t = fb.start_table(1);
            fb.add_i16(&mut t, 0, PRECISION_SINGLE);
            (ARROW_TYPE_FLOATING_POINT, fb.end_table(t))
        }
        ArrowDataType::Float64 => {
            let mut t = fb.start_table(1);
            fb.add_i16(&mut t, 0, PRECISION_DOUBLE);
            (ARROW_TYPE_FLOATING_POINT, fb.end_table(t))
        }
        ArrowDataType::Utf8 => {
            let t = fb.start_table(0);
            (ARROW_TYPE_UTF8, fb.end_table(t))
        }
    };

    let mut t = fb.start_table(7);
    fb.add_uoffset(&mut t, 0, name_off);
    fb.add_bool(&mut t, 1, field.nullable);
    fb.add_u8(&mut t, 2, type_disc);
    fb.add_uoffset(&mut t, 3, type_off);
    // slot 4: dictionary (omitted)
    fb.add_uoffset(&mut t, 5, children_off);
    // slot 6: custom_metadata (omitted)
    fb.end_table(t)
}

fn encapsulate_message(metadata: &[u8], body: &[u8]) -> Vec<u8> {
    let meta_padded = metadata.len().next_multiple_of(8);
    let mut out = Vec::with_capacity(8 + meta_padded + body.len());
    out.extend_from_slice(&ARROW_CONTINUATION_MARKER);
    out.extend_from_slice(&(meta_padded as i32).to_le_bytes());
    out.extend_from_slice(metadata);
    out.resize(8 + meta_padded, 0);
    out.extend_from_slice(body);
    out
}

/// Encode an Arrow IPC V5 Schema encapsulated message.
pub fn encode_schema_message(schema: &ArrowSchema) -> Vec<u8> {
    let mut fb = FbBuilder::new(512);
    let field_offsets: Vec<usize> = schema.fields.iter().map(|f| write_field(&mut fb, f)).collect();
    let fields_vec = fb.create_uoffset_vector(&field_offsets);
    let meta_vec = write_key_values(&mut fb, &schema.metadata);

    let mut st = fb.start_table(4);
    // slot 0: endianness = Little (0, default)
    fb.add_uoffset(&mut st, 1, fields_vec);
    if let Some(m) = meta_vec {
        fb.add_uoffset(&mut st, 2, m);
    }
    let schema_off = fb.end_table(st);

    let mut mt = fb.start_table(5);
    fb.add_i16(&mut mt, 0, ARROW_METADATA_VERSION_V5);
    fb.add_u8(&mut mt, 1, MSG_HEADER_SCHEMA);
    fb.add_uoffset(&mut mt, 2, schema_off);
    // slot 3: bodyLength = 0
    let msg_off = fb.end_table(mt);

    let fb_bytes = fb.finish(msg_off);
    encapsulate_message(&fb_bytes, &[])
}

fn pad_to_64(body: &mut Vec<u8>) {
    let aligned = body.len().next_multiple_of(ARROW_BUFFER_ALIGNMENT);
    body.resize(aligned, 0);
}

/// Encode a single Arrow IPC V5 RecordBatch encapsulated message with 64-byte aligned LE buffers.
pub fn encode_record_batch_message(
    schema: &ArrowSchema,
    batch: &ArrowRecordBatch,
) -> Result<Vec<u8>> {
    if batch.columns.len() != schema.fields.len() {
        return Err("schema_mismatch");
    }
    for (field, col) in schema.fields.iter().zip(batch.columns.iter()) {
        if field.data_type != col.data_type() || col.len() != batch.num_rows {
            return Err("schema_mismatch");
        }
    }

    let mut nodes: Vec<(i64, i64)> = Vec::with_capacity(batch.columns.len());
    let mut buffers: Vec<(i64, i64)> = Vec::with_capacity(batch.columns.len() * 3);
    let mut body: Vec<u8> = Vec::new();

    for col in &batch.columns {
        nodes.push((batch.num_rows as i64, 0));
        // Validity bitmap buffer: 0 nulls -> length 0 at 64B-aligned offset.
        pad_to_64(&mut body);
        buffers.push((body.len() as i64, 0));

        match col {
            ArrowArray::UInt8(vals) => {
                pad_to_64(&mut body);
                let start = body.len();
                body.extend_from_slice(vals);
                buffers.push((start as i64, vals.len() as i64));
                pad_to_64(&mut body);
            }
            ArrowArray::Int32(vals) => {
                pad_to_64(&mut body);
                let start = body.len();
                for &v in vals {
                    body.extend_from_slice(&v.to_le_bytes());
                }
                buffers.push((start as i64, (vals.len() * 4) as i64));
                pad_to_64(&mut body);
            }
            ArrowArray::UInt32(vals) => {
                pad_to_64(&mut body);
                let start = body.len();
                for &v in vals {
                    body.extend_from_slice(&v.to_le_bytes());
                }
                buffers.push((start as i64, (vals.len() * 4) as i64));
                pad_to_64(&mut body);
            }
            ArrowArray::Int64(vals) => {
                pad_to_64(&mut body);
                let start = body.len();
                for &v in vals {
                    body.extend_from_slice(&v.to_le_bytes());
                }
                buffers.push((start as i64, (vals.len() * 8) as i64));
                pad_to_64(&mut body);
            }
            ArrowArray::UInt64(vals) => {
                pad_to_64(&mut body);
                let start = body.len();
                for &v in vals {
                    body.extend_from_slice(&v.to_le_bytes());
                }
                buffers.push((start as i64, (vals.len() * 8) as i64));
                pad_to_64(&mut body);
            }
            ArrowArray::Float32(vals) => {
                pad_to_64(&mut body);
                let start = body.len();
                for &v in vals {
                    body.extend_from_slice(&v.to_le_bytes());
                }
                buffers.push((start as i64, (vals.len() * 4) as i64));
                pad_to_64(&mut body);
            }
            ArrowArray::Float64(vals) => {
                pad_to_64(&mut body);
                let start = body.len();
                for &v in vals {
                    body.extend_from_slice(&v.to_le_bytes());
                }
                buffers.push((start as i64, (vals.len() * 8) as i64));
                pad_to_64(&mut body);
            }
            ArrowArray::Utf8(vals) => {
                // Offsets buffer: (N + 1) i32 little-endian offsets.
                pad_to_64(&mut body);
                let off_start = body.len();
                let mut running: i32 = 0;
                body.extend_from_slice(&running.to_le_bytes());
                for s in vals {
                    let slen = i32::try_from(s.len()).map_err(|_| "size_overflow")?;
                    running = running.checked_add(slen).ok_or("size_overflow")?;
                    body.extend_from_slice(&running.to_le_bytes());
                }
                let off_len = (vals.len() + 1) * 4;
                buffers.push((off_start as i64, off_len as i64));
                pad_to_64(&mut body);

                // Character data buffer.
                let data_start = body.len();
                for s in vals {
                    body.extend_from_slice(s.as_bytes());
                }
                let data_len = body.len() - data_start;
                buffers.push((data_start as i64, data_len as i64));
                pad_to_64(&mut body);
            }
        }
    }

    let mut fb = FbBuilder::new(512);
    let nodes_vec = fb.create_pair_i64_struct_vector(&nodes);
    let bufs_vec = fb.create_pair_i64_struct_vector(&buffers);
    let mut rb = fb.start_table(5);
    fb.add_i64(&mut rb, 0, batch.num_rows as i64);
    fb.add_uoffset(&mut rb, 1, nodes_vec);
    fb.add_uoffset(&mut rb, 2, bufs_vec);
    let rb_off = fb.end_table(rb);

    let mut mt = fb.start_table(5);
    fb.add_i16(&mut mt, 0, ARROW_METADATA_VERSION_V5);
    fb.add_u8(&mut mt, 1, MSG_HEADER_RECORD_BATCH);
    fb.add_uoffset(&mut mt, 2, rb_off);
    fb.add_i64(&mut mt, 3, body.len() as i64);
    let msg_off = fb.end_table(mt);

    let fb_bytes = fb.finish(msg_off);
    Ok(encapsulate_message(&fb_bytes, &body))
}

/// Encode a complete Arrow IPC Stream (Schema + N RecordBatches + EOS marker).
pub fn encode_arrow_stream(schema: &ArrowSchema, batches: &[ArrowRecordBatch]) -> Result<Vec<u8>> {
    let mut out = encode_schema_message(schema);
    for batch in batches {
        let msg = encode_record_batch_message(schema, batch)?;
        out.extend_from_slice(&msg);
    }
    out.extend_from_slice(&ARROW_EOS_MARKER);
    Ok(out)
}

// --- Pure-Rust Flatbuffers & Arrow IPC Stream Reader / Verifier ---

struct FbReader<'a>(&'a [u8]);

impl<'a> FbReader<'a> {
    fn read_u8(&self, pos: usize) -> Result<u8> {
        self.0.get(pos).copied().ok_or("bad_flatbuffer")
    }

    fn read_u16(&self, pos: usize) -> Result<u16> {
        let s = self.0.get(pos..pos + 2).ok_or("bad_flatbuffer")?;
        Ok(u16::from_le_bytes([s[0], s[1]]))
    }

    fn read_i16(&self, pos: usize) -> Result<i16> {
        let s = self.0.get(pos..pos + 2).ok_or("bad_flatbuffer")?;
        Ok(i16::from_le_bytes([s[0], s[1]]))
    }

    fn read_u32(&self, pos: usize) -> Result<u32> {
        let s = self.0.get(pos..pos + 4).ok_or("bad_flatbuffer")?;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn read_i32(&self, pos: usize) -> Result<i32> {
        let s = self.0.get(pos..pos + 4).ok_or("bad_flatbuffer")?;
        Ok(i32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn read_i64(&self, pos: usize) -> Result<i64> {
        let s = self.0.get(pos..pos + 8).ok_or("bad_flatbuffer")?;
        Ok(i64::from_le_bytes(s.try_into().unwrap()))
    }

    fn root_table(&self) -> Result<usize> {
        let off = self.read_u32(0)? as usize;
        if off + 4 > self.0.len() {
            return Err("bad_flatbuffer");
        }
        Ok(off)
    }

    fn field_pos(&self, table: usize, slot: usize) -> Result<Option<usize>> {
        let soff = self.read_i32(table)?;
        let vtable = (table as i64 - i64::from(soff)) as usize;
        if vtable + 4 > self.0.len() {
            return Err("bad_flatbuffer");
        }
        let vlen = self.read_u16(vtable)? as usize;
        let tlen = self.read_u16(vtable + 2)? as usize;
        if vlen < 4 || vtable + vlen > self.0.len() || table + tlen > self.0.len() {
            return Err("bad_flatbuffer");
        }
        let entry_pos = vtable + 4 + slot * 2;
        if entry_pos + 2 > vtable + vlen {
            return Ok(None);
        }
        let foff = self.read_u16(entry_pos)? as usize;
        if foff == 0 {
            return Ok(None);
        }
        if foff >= tlen {
            return Err("bad_flatbuffer");
        }
        Ok(Some(table + foff))
    }

    fn follow_uoffset(&self, pos: usize) -> Result<usize> {
        let rel = self.read_u32(pos)? as usize;
        let dst = pos.checked_add(rel).ok_or("bad_flatbuffer")?;
        if dst >= self.0.len() {
            return Err("bad_flatbuffer");
        }
        Ok(dst)
    }

    fn read_string(&self, uoff_pos: usize) -> Result<String> {
        let vec_pos = self.follow_uoffset(uoff_pos)?;
        let len = self.read_u32(vec_pos)? as usize;
        let slice = self.0.get(vec_pos + 4..vec_pos + 4 + len).ok_or("bad_flatbuffer")?;
        std::str::from_utf8(slice).map(str::to_owned).map_err(|_| "bad_flatbuffer")
    }

    fn read_uoffset_vec(&self, uoff_pos: usize) -> Result<Vec<usize>> {
        let vec_pos = self.follow_uoffset(uoff_pos)?;
        let len = self.read_u32(vec_pos)? as usize;
        let mut out = Vec::with_capacity(len.min(4096));
        for i in 0..len {
            let elem_uoff = vec_pos + 4 + i * 4;
            out.push(self.follow_uoffset(elem_uoff)?);
        }
        Ok(out)
    }

    fn read_pair_i64_vec(&self, uoff_pos: usize) -> Result<Vec<(i64, i64)>> {
        let vec_pos = self.follow_uoffset(uoff_pos)?;
        let len = self.read_u32(vec_pos)? as usize;
        let mut out = Vec::with_capacity(len.min(4096));
        for i in 0..len {
            let base = vec_pos + 4 + i * 16;
            let a = self.read_i64(base)?;
            let b = self.read_i64(base + 8)?;
            out.push((a, b));
        }
        Ok(out)
    }
}

/// Decoded Arrow IPC Stream containing the verified schema and all batches.
#[derive(Clone, Debug, PartialEq)]
pub struct DecodedArrowStream {
    pub schema: ArrowSchema,
    pub batches: Vec<ArrowRecordBatch>,
}

/// Decode and strictly verify an Apache Arrow IPC V5 Stream (64B buffer alignment, bounds, EOS).
pub fn decode_arrow_stream(data: &[u8]) -> Result<DecodedArrowStream> {
    let mut pos = 0usize;
    let mut schema: Option<ArrowSchema> = None;
    let mut batches: Vec<ArrowRecordBatch> = Vec::new();
    let mut saw_eos = false;

    while pos < data.len() {
        if pos + 8 > data.len() {
            return Err("truncated_stream");
        }
        if data[pos..pos + 4] != ARROW_CONTINUATION_MARKER {
            return Err("bad_arrow_continuation");
        }
        let meta_len = i32::from_le_bytes(data[pos + 4..pos + 8].try_into().unwrap());
        pos += 8;
        if meta_len == 0 {
            saw_eos = true;
            break;
        }
        if meta_len < 0 || (meta_len as usize) % 8 != 0 {
            return Err("bad_arrow_metadata_len");
        }
        let meta_len = meta_len as usize;
        if pos + meta_len > data.len() {
            return Err("truncated_stream");
        }
        let fb_slice = &data[pos..pos + meta_len];
        pos += meta_len;

        let fb = FbReader(fb_slice);
        let msg = fb.root_table()?;
        let version = match fb.field_pos(msg, 0)? {
            Some(p) => fb.read_i16(p)?,
            None => 0,
        };
        if version != ARROW_METADATA_VERSION_V5 {
            return Err("unsupported_arrow_version");
        }
        let header_type = match fb.field_pos(msg, 1)? {
            Some(p) => fb.read_u8(p)?,
            None => 0,
        };
        let header_uoff = fb.field_pos(msg, 2)?.ok_or("bad_flatbuffer")?;
        let header_table = fb.follow_uoffset(header_uoff)?;
        let body_len = match fb.field_pos(msg, 3)? {
            Some(p) => fb.read_i64(p)?,
            None => 0,
        };
        if body_len < 0 {
            return Err("bad_flatbuffer");
        }
        let body_len = usize::try_from(body_len).map_err(|_| "bad_flatbuffer")?;
        if pos + body_len > data.len() {
            return Err("truncated_stream");
        }
        let body = &data[pos..pos + body_len];
        pos += body_len;

        match header_type {
            MSG_HEADER_SCHEMA => {
                if schema.is_some() {
                    return Err("duplicate_schema");
                }
                let endianness = match fb.field_pos(header_table, 0)? {
                    Some(p) => fb.read_i16(p)?,
                    None => 0,
                };
                if endianness != 0 {
                    return Err("unsupported_endianness");
                }
                let fields_uoff = fb.field_pos(header_table, 1)?.ok_or("bad_flatbuffer")?;
                let field_tables = fb.read_uoffset_vec(fields_uoff)?;
                let mut fields = Vec::with_capacity(field_tables.len());
                for ft in field_tables {
                    let name_uoff = fb.field_pos(ft, 0)?.ok_or("bad_flatbuffer")?;
                    let name = fb.read_string(name_uoff)?;
                    let nullable = match fb.field_pos(ft, 1)? {
                        Some(p) => fb.read_u8(p)? != 0,
                        None => false,
                    };
                    let t_disc = fb.field_pos(ft, 2)?.ok_or("bad_flatbuffer")?;
                    let t_disc = fb.read_u8(t_disc)?;
                    let t_uoff = fb.field_pos(ft, 3)?.ok_or("bad_flatbuffer")?;
                    let t_table = fb.follow_uoffset(t_uoff)?;
                    let data_type = match t_disc {
                        ARROW_TYPE_INT => {
                            let bits = match fb.field_pos(t_table, 0)? {
                                Some(p) => fb.read_i32(p)?,
                                None => 0,
                            };
                            let signed = match fb.field_pos(t_table, 1)? {
                                Some(p) => fb.read_u8(p)? != 0,
                                None => false,
                            };
                            match (bits, signed) {
                                (8, false) => ArrowDataType::UInt8,
                                (32, true) => ArrowDataType::Int32,
                                (32, false) => ArrowDataType::UInt32,
                                (64, true) => ArrowDataType::Int64,
                                (64, false) => ArrowDataType::UInt64,
                                _ => return Err("unsupported_arrow_type"),
                            }
                        }
                        ARROW_TYPE_FLOATING_POINT => {
                            let prec = match fb.field_pos(t_table, 0)? {
                                Some(p) => fb.read_i16(p)?,
                                None => 0,
                            };
                            match prec {
                                PRECISION_SINGLE => ArrowDataType::Float32,
                                PRECISION_DOUBLE => ArrowDataType::Float64,
                                _ => return Err("unsupported_arrow_type"),
                            }
                        }
                        ARROW_TYPE_UTF8 => ArrowDataType::Utf8,
                        _ => return Err("unsupported_arrow_type"),
                    };
                    fields.push(ArrowField { name, data_type, nullable });
                }
                let mut metadata = BTreeMap::new();
                if let Some(meta_uoff) = fb.field_pos(header_table, 2)? {
                    for kv in fb.read_uoffset_vec(meta_uoff)? {
                        let k = fb.read_string(fb.field_pos(kv, 0)?.ok_or("bad_flatbuffer")?)?;
                        let v = fb.read_string(fb.field_pos(kv, 1)?.ok_or("bad_flatbuffer")?)?;
                        metadata.insert(k, v);
                    }
                }
                schema = Some(ArrowSchema { fields, metadata });
            }
            MSG_HEADER_RECORD_BATCH => {
                let Some(ref sch) = schema else {
                    return Err("missing_schema");
                };
                let num_rows = match fb.field_pos(header_table, 0)? {
                    Some(p) => fb.read_i64(p)?,
                    None => 0,
                };
                if num_rows < 0 {
                    return Err("bad_flatbuffer");
                }
                let num_rows = usize::try_from(num_rows).map_err(|_| "bad_flatbuffer")?;
                let nodes = fb.read_pair_i64_vec(
                    fb.field_pos(header_table, 1)?.ok_or("bad_flatbuffer")?,
                )?;
                let bufs = fb.read_pair_i64_vec(
                    fb.field_pos(header_table, 2)?.ok_or("bad_flatbuffer")?,
                )?;
                if nodes.len() != sch.fields.len() {
                    return Err("schema_mismatch");
                }

                let mut buf_idx = 0usize;
                let mut columns = Vec::with_capacity(sch.fields.len());
                let slice_buf = |pair: (i64, i64)| -> Result<&[u8]> {
                    if pair.0 < 0 || pair.1 < 0 {
                        return Err("bad_buffer_bounds");
                    }
                    let off = usize::try_from(pair.0).map_err(|_| "bad_buffer_bounds")?;
                    let len = usize::try_from(pair.1).map_err(|_| "bad_buffer_bounds")?;
                    if len > 0 && off % ARROW_BUFFER_ALIGNMENT != 0 {
                        return Err("unaligned_buffer");
                    }
                    let end = off.checked_add(len).ok_or("bad_buffer_bounds")?;
                    body.get(off..end).ok_or("truncated_stream")
                };

                for (col_idx, field) in sch.fields.iter().enumerate() {
                    let (node_len, null_count) = nodes[col_idx];
                    if node_len as usize != num_rows || null_count != 0 {
                        return Err("schema_mismatch");
                    }
                    // Consume validity bitmap buffer.
                    let val_pair = *bufs.get(buf_idx).ok_or("bad_buffer_bounds")?;
                    buf_idx += 1;
                    let _ = slice_buf(val_pair)?;

                    match field.data_type {
                        ArrowDataType::UInt8 => {
                            let data_pair = *bufs.get(buf_idx).ok_or("bad_buffer_bounds")?;
                            buf_idx += 1;
                            let raw = slice_buf(data_pair)?;
                            if raw.len() != num_rows {
                                return Err("truncated_stream");
                            }
                            columns.push(ArrowArray::UInt8(raw.to_vec()));
                        }
                        ArrowDataType::Int32 => {
                            let data_pair = *bufs.get(buf_idx).ok_or("bad_buffer_bounds")?;
                            buf_idx += 1;
                            let raw = slice_buf(data_pair)?;
                            if raw.len() != num_rows * 4 {
                                return Err("truncated_stream");
                            }
                            let vals = raw.as_chunks::<4>().0.iter().copied().map(i32::from_le_bytes).collect();
                            columns.push(ArrowArray::Int32(vals));
                        }
                        ArrowDataType::UInt32 => {
                            let data_pair = *bufs.get(buf_idx).ok_or("bad_buffer_bounds")?;
                            buf_idx += 1;
                            let raw = slice_buf(data_pair)?;
                            if raw.len() != num_rows * 4 {
                                return Err("truncated_stream");
                            }
                            let vals = raw.as_chunks::<4>().0.iter().copied().map(u32::from_le_bytes).collect();
                            columns.push(ArrowArray::UInt32(vals));
                        }
                        ArrowDataType::Int64 => {
                            let data_pair = *bufs.get(buf_idx).ok_or("bad_buffer_bounds")?;
                            buf_idx += 1;
                            let raw = slice_buf(data_pair)?;
                            if raw.len() != num_rows * 8 {
                                return Err("truncated_stream");
                            }
                            let vals = raw.as_chunks::<8>().0.iter().copied().map(i64::from_le_bytes).collect();
                            columns.push(ArrowArray::Int64(vals));
                        }
                        ArrowDataType::UInt64 => {
                            let data_pair = *bufs.get(buf_idx).ok_or("bad_buffer_bounds")?;
                            buf_idx += 1;
                            let raw = slice_buf(data_pair)?;
                            if raw.len() != num_rows * 8 {
                                return Err("truncated_stream");
                            }
                            let vals = raw.as_chunks::<8>().0.iter().copied().map(u64::from_le_bytes).collect();
                            columns.push(ArrowArray::UInt64(vals));
                        }
                        ArrowDataType::Float32 => {
                            let data_pair = *bufs.get(buf_idx).ok_or("bad_buffer_bounds")?;
                            buf_idx += 1;
                            let raw = slice_buf(data_pair)?;
                            if raw.len() != num_rows * 4 {
                                return Err("truncated_stream");
                            }
                            let vals = raw.as_chunks::<4>().0.iter().copied().map(f32::from_le_bytes).collect();
                            columns.push(ArrowArray::Float32(vals));
                        }
                        ArrowDataType::Float64 => {
                            let data_pair = *bufs.get(buf_idx).ok_or("bad_buffer_bounds")?;
                            buf_idx += 1;
                            let raw = slice_buf(data_pair)?;
                            if raw.len() != num_rows * 8 {
                                return Err("truncated_stream");
                            }
                            let vals = raw.as_chunks::<8>().0.iter().copied().map(f64::from_le_bytes).collect();
                            columns.push(ArrowArray::Float64(vals));
                        }
                        ArrowDataType::Utf8 => {
                            let off_pair = *bufs.get(buf_idx).ok_or("bad_buffer_bounds")?;
                            let data_pair = *bufs.get(buf_idx + 1).ok_or("bad_buffer_bounds")?;
                            buf_idx += 2;
                            let off_raw = slice_buf(off_pair)?;
                            let data_raw = slice_buf(data_pair)?;
                            if off_raw.len() != (num_rows + 1) * 4 {
                                return Err("truncated_stream");
                            }
                            let offsets: Vec<i32> = off_raw
                                .as_chunks::<4>()
                                .0
                                .iter()
                                .copied()
                                .map(i32::from_le_bytes)
                                .collect();
                            let mut strings = Vec::with_capacity(num_rows);
                            for w in offsets.windows(2) {
                                if w[0] < 0 || w[1] < w[0] || (w[1] as usize) > data_raw.len() {
                                    return Err("bad_buffer_bounds");
                                }
                                let s = std::str::from_utf8(&data_raw[w[0] as usize..w[1] as usize])
                                    .map_err(|_| "bad_utf8")?;
                                strings.push(s.to_owned());
                            }
                            columns.push(ArrowArray::Utf8(strings));
                        }
                    }
                }
                if buf_idx != bufs.len() {
                    return Err("bad_buffer_bounds");
                }
                batches.push(ArrowRecordBatch { num_rows, columns });
            }
            _ => return Err("unsupported_arrow_message"),
        }
    }

    if !saw_eos {
        return Err("missing_eos");
    }
    if pos != data.len() {
        return Err("trailing_stream_bytes");
    }
    let schema = schema.ok_or("missing_schema")?;
    Ok(DecodedArrowStream { schema, batches })
}

/// Verify that a decoded stream has exact expected batch and row counts (catching omitted batches).
pub fn verify_stream_completeness(
    decoded: &DecodedArrowStream,
    expected_batches: usize,
    expected_rows: usize,
) -> Result<()> {
    if decoded.batches.len() != expected_batches {
        return Err("omitted_batch");
    }
    let actual_rows: usize = decoded.batches.iter().map(|b| b.num_rows).sum();
    if actual_rows != expected_rows {
        return Err("omitted_batch");
    }
    Ok(())
}

// --- Artifact Extraction Helpers for Gateway Flight Endpoints ---

/// Extract vertices and triangles from a valid binary glTF 2.0 (`glb`) artifact.
pub fn extract_glb_mesh(glb: &[u8]) -> Result<(Vec<MeshVertexRow>, Vec<MeshTriangleRow>)> {
    if glb.len() < 28 || &glb[0..4] != b"glTF" {
        return Err("invalid_glb");
    }
    let version = u32::from_le_bytes(glb[4..8].try_into().unwrap());
    let total_len = u32::from_le_bytes(glb[8..12].try_into().unwrap()) as usize;
    if version != 2 || total_len > glb.len() {
        return Err("invalid_glb");
    }
    let json_len = u32::from_le_bytes(glb[12..16].try_into().unwrap()) as usize;
    if &glb[16..20] != b"JSON" || 20 + json_len + 8 > total_len {
        return Err("invalid_glb");
    }
    let doc: Value = serde_json::from_slice(&glb[20..20 + json_len]).map_err(|_| "invalid_glb")?;
    let bin_hdr = 20 + json_len;
    let bin_len = u32::from_le_bytes(glb[bin_hdr..bin_hdr + 4].try_into().unwrap()) as usize;
    if &glb[bin_hdr + 4..bin_hdr + 8] != b"BIN\0" || bin_hdr + 8 + bin_len > total_len {
        return Err("invalid_glb");
    }
    let bin = &glb[bin_hdr + 8..bin_hdr + 8 + bin_len];

    let prim = doc["meshes"][0]["primitives"][0].as_object().ok_or("invalid_glb")?;
    let pos_acc_idx = prim["attributes"]["POSITION"].as_u64().ok_or("invalid_glb")? as usize;
    let idx_acc_idx = prim["indices"].as_u64().ok_or("invalid_glb")? as usize;

    let accessors = doc["accessors"].as_array().ok_or("invalid_glb")?;
    let views = doc["bufferViews"].as_array().ok_or("invalid_glb")?;

    let pos_acc = accessors.get(pos_acc_idx).ok_or("invalid_glb")?;
    let pos_bv = views
        .get(pos_acc["bufferView"].as_u64().ok_or("invalid_glb")? as usize)
        .ok_or("invalid_glb")?;
    let pos_count = pos_acc["count"].as_u64().ok_or("invalid_glb")? as usize;
    let pos_off = pos_bv["byteOffset"].as_u64().unwrap_or(0) as usize
        + pos_acc["byteOffset"].as_u64().unwrap_or(0) as usize;
    let pos_slice = bin.get(pos_off..pos_off + pos_count * 12).ok_or("invalid_glb")?;
    let mut vertices = Vec::with_capacity(pos_count);
    for (i, chunk) in pos_slice.as_chunks::<12>().0.iter().enumerate() {
        let x = f32::from_le_bytes(chunk[0..4].try_into().unwrap());
        let y = f32::from_le_bytes(chunk[4..8].try_into().unwrap());
        let z = f32::from_le_bytes(chunk[8..12].try_into().unwrap());
        vertices.push(MeshVertexRow { vertex_index: i as u32, x, y, z });
    }

    let idx_acc = accessors.get(idx_acc_idx).ok_or("invalid_glb")?;
    let idx_bv = views
        .get(idx_acc["bufferView"].as_u64().ok_or("invalid_glb")? as usize)
        .ok_or("invalid_glb")?;
    let idx_count = idx_acc["count"].as_u64().ok_or("invalid_glb")? as usize;
    let comp_type = idx_acc["componentType"].as_u64().ok_or("invalid_glb")?;
    let idx_off = idx_bv["byteOffset"].as_u64().unwrap_or(0) as usize
        + idx_acc["byteOffset"].as_u64().unwrap_or(0) as usize;
    let indices: Vec<u32> = match comp_type {
        5125 => {
            let s = bin.get(idx_off..idx_off + idx_count * 4).ok_or("invalid_glb")?;
            s.as_chunks::<4>().0.iter().copied().map(u32::from_le_bytes).collect()
        }
        5123 => {
            let s = bin.get(idx_off..idx_off + idx_count * 2).ok_or("invalid_glb")?;
            s.as_chunks::<2>()
                .0
                .iter()
                .copied()
                .map(|c| u32::from(u16::from_le_bytes(c)))
                .collect()
        }
        _ => return Err("invalid_glb"),
    };
    let mut triangles = Vec::with_capacity(indices.len() / 3);
    for (t, tri) in indices.as_chunks::<3>().0.iter().enumerate() {
        triangles.push(MeshTriangleRow {
            triangle_index: t as u32,
            v0: tri[0],
            v1: tri[1],
            v2: tri[2],
            face_id: -1,
        });
    }
    Ok((vertices, triangles))
}

/// Extract vertices and triangles from a binary STL artifact (80B header + u32 count + 50B facets).
pub fn extract_stl_mesh(stl: &[u8]) -> Result<(Vec<MeshVertexRow>, Vec<MeshTriangleRow>)> {
    if stl.len() < 84 {
        return Err("invalid_stl");
    }
    let tri_count = u32::from_le_bytes(stl[80..84].try_into().unwrap()) as usize;
    let expected_len = 84usize.checked_add(tri_count.checked_mul(50).ok_or("invalid_stl")?).ok_or("invalid_stl")?;
    if stl.len() != expected_len {
        return Err("invalid_stl");
    }
    let mut vertices = Vec::with_capacity(tri_count * 3);
    let mut triangles = Vec::with_capacity(tri_count);
    for t in 0..tri_count {
        let base = 84 + t * 50 + 12; // skip 12-byte normal
        let vbase = (t * 3) as u32;
        for v in 0..3 {
            let off = base + v * 12;
            let x = f32::from_le_bytes(stl[off..off + 4].try_into().unwrap());
            let y = f32::from_le_bytes(stl[off + 4..off + 8].try_into().unwrap());
            let z = f32::from_le_bytes(stl[off + 8..off + 12].try_into().unwrap());
            vertices.push(MeshVertexRow { vertex_index: vbase + v as u32, x, y, z });
        }
        triangles.push(MeshTriangleRow {
            triangle_index: t as u32,
            v0: vbase,
            v1: vbase + 1,
            v2: vbase + 2,
            face_id: -1,
        });
    }
    Ok((vertices, triangles))
}

/// Extract `motion.v1` rows from a Hiram `motion` JSON artifact.
pub fn extract_motion_rows(raw: &[u8]) -> Result<Vec<MotionRow>> {
    let val: Value = serde_json::from_slice(raw).map_err(|_| "invalid_motion")?;
    let segs = val
        .get("segments")
        .and_then(Value::as_array)
        .or_else(|| val.get("moves").and_then(Value::as_array))
        .ok_or("invalid_motion")?;
    let mut out = Vec::with_capacity(segs.len());
    for (idx, seg) in segs.iter().enumerate() {
        let line = seg["line"].as_u64().unwrap_or(idx as u64 + 1) as u32;
        let kind = seg["kind"].as_str().unwrap_or("linear").to_string();
        let arr3 = |key: &str| -> [f64; 3] {
            seg.get(key)
                .and_then(Value::as_array)
                .filter(|a| a.len() >= 3)
                .map(|a| {
                    [
                        a[0].as_f64().unwrap_or(0.0),
                        a[1].as_f64().unwrap_or(0.0),
                        a[2].as_f64().unwrap_or(0.0),
                    ]
                })
                .unwrap_or([0.0, 0.0, 0.0])
        };
        let p0 = if seg.get("startMm").is_some() {
            arr3("startMm")
        } else {
            [
                seg["x0"].as_f64().unwrap_or(0.0),
                seg["y0"].as_f64().unwrap_or(0.0),
                seg["z0"].as_f64().unwrap_or(0.0),
            ]
        };
        let p1 = if seg.get("endMm").is_some() {
            arr3("endMm")
        } else {
            [
                seg["x1"].as_f64().unwrap_or(0.0),
                seg["y1"].as_f64().unwrap_or(0.0),
                seg["z1"].as_f64().unwrap_or(0.0),
            ]
        };
        let feed = seg["feedMmMin"]
            .as_f64()
            .or_else(|| seg["feed"].as_f64())
            .unwrap_or(0.0);
        out.push(MotionRow {
            segment_index: idx as u32,
            line,
            kind,
            x0: p0[0],
            y0: p0[1],
            z0: p0[2],
            x1: p1[0],
            y1: p1[1],
            z1: p1[2],
            feed_mm_min: feed,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_all_5_typed_schemas_with_64b_alignment_and_v5_flatbuffers() {
        let meta = BTreeMap::from([("hiram.units".into(), "mm".into())]);

        // 1. mesh.vertices.v1
        let s1 = FlightSchemaKind::MeshVerticesV1.schema(meta.clone());
        let b1 = build_mesh_vertices_batch(&[
            MeshVertexRow { vertex_index: 0, x: 1.25, y: -2.5, z: 3.0 },
            MeshVertexRow { vertex_index: 1, x: 4.5, y: 0.0, z: -1.75 },
        ]);
        let bytes1 = encode_arrow_stream(&s1, std::slice::from_ref(&b1)).unwrap();
        let dec1 = decode_arrow_stream(&bytes1).unwrap();
        assert_eq!(dec1.schema, s1);
        assert_eq!(dec1.batches, vec![b1]);
        verify_stream_completeness(&dec1, 1, 2).unwrap();

        // 2. mesh.triangles.v1
        let s2 = FlightSchemaKind::MeshTrianglesV1.schema(meta.clone());
        let b2 = build_mesh_triangles_batch(&[
            MeshTriangleRow { triangle_index: 0, v0: 0, v1: 1, v2: 2, face_id: 7 },
        ]);
        let bytes2 = encode_arrow_stream(&s2, std::slice::from_ref(&b2)).unwrap();
        let dec2 = decode_arrow_stream(&bytes2).unwrap();
        assert_eq!(dec2.schema, s2);
        assert_eq!(dec2.batches, vec![b2]);

        // 3. tridexel.v1
        let s3 = FlightSchemaKind::TridexelV1.schema(meta.clone());
        let b3 = build_tridexel_batch(&[
            TridexelRow { axis: 2, i: 10, j: 20, z_lo_10nm: -50_000, z_hi_10nm: 1_250_000, seg_id: 42 },
        ]);
        let bytes3 = encode_arrow_stream(&s3, std::slice::from_ref(&b3)).unwrap();
        let dec3 = decode_arrow_stream(&bytes3).unwrap();
        assert_eq!(dec3.schema, s3);
        assert_eq!(dec3.batches, vec![b3]);

        // 4. voxels.v1
        let s4 = FlightSchemaKind::VoxelsV1.schema(meta.clone());
        let b4 = build_voxels_batch(&[
            VoxelRow { ix: -1, iy: 2, iz: 3, value: -0.025, flags: 0x10 },
        ]);
        let bytes4 = encode_arrow_stream(&s4, std::slice::from_ref(&b4)).unwrap();
        let dec4 = decode_arrow_stream(&bytes4).unwrap();
        assert_eq!(dec4.schema, s4);
        assert_eq!(dec4.batches, vec![b4]);

        // 5. motion.v1 (includes Utf8 variable-width string column!)
        let s5 = FlightSchemaKind::MotionV1.schema(meta);
        let b5 = build_motion_batch(&[
            MotionRow {
                segment_index: 0,
                line: 10,
                kind: "rapid".into(),
                x0: 0.0,
                y0: 0.0,
                z0: 10.0,
                x1: 5.0,
                y1: 5.0,
                z1: 10.0,
                feed_mm_min: 10000.0,
            },
            MotionRow {
                segment_index: 1,
                line: 20,
                kind: "linear".into(),
                x0: 5.0,
                y0: 5.0,
                z0: 10.0,
                x1: 5.0,
                y1: 5.0,
                z1: -2.0,
                feed_mm_min: 450.0,
            },
        ]);
        let bytes5 = encode_arrow_stream(&s5, std::slice::from_ref(&b5)).unwrap();
        let dec5 = decode_arrow_stream(&bytes5).unwrap();
        assert_eq!(dec5.schema, s5);
        assert_eq!(dec5.batches, vec![b5]);
    }

    #[test]
    fn rejects_truncated_stream_missing_eos_and_omitted_batch() {
        let s = FlightSchemaKind::MeshVerticesV1.schema(BTreeMap::new());
        let b1 = build_mesh_vertices_batch(&[MeshVertexRow {
            vertex_index: 0,
            x: 1.0,
            y: 2.0,
            z: 3.0,
        }]);
        let b2 = build_mesh_vertices_batch(&[MeshVertexRow {
            vertex_index: 1,
            x: 4.0,
            y: 5.0,
            z: 6.0,
        }]);
        let full = encode_arrow_stream(&s, &[b1.clone(), b2]).unwrap();
        let dec = decode_arrow_stream(&full).unwrap();
        verify_stream_completeness(&dec, 2, 2).unwrap();

        // Missing EOS marker rejected.
        let no_eos = &full[..full.len() - 8];
        assert_eq!(decode_arrow_stream(no_eos).err(), Some("missing_eos"));

        // Truncated mid-batch rejected.
        let truncated = &full[..full.len() - 32];
        assert_eq!(decode_arrow_stream(truncated).err(), Some("truncated_stream"));

        // Omitted batch detected by completeness check.
        let one_batch = encode_arrow_stream(&s, &[b1]).unwrap();
        let dec_one = decode_arrow_stream(&one_batch).unwrap();
        assert_eq!(verify_stream_completeness(&dec_one, 2, 2).err(), Some("omitted_batch"));
    }
}
