// SPDX-License-Identifier: AGPL-3.0-only
//! Pure-Rust WebAssembly 1.0 binary validator, import auditor, and deterministic
//! NaN-canonicalizing MVP interpreter with `FuelMeter`, `StoreLimits`, and epoch
//! interruption enforcement.
//!
//! Zero external crates (`#![forbid(unsafe_code)]`), capable of auditing any real
//! `.wasm` binary for forbidden WASI/env imports AND executing MVP bytecode under
//! strict fuel, memory, epoch, NaN-canonicalization, and trap bounds.

use std::collections::BTreeMap;

use hiram_verify_kernel::{
    FuelMeter, KernelFault, KernelResult, canonicalize_nan_f32, canonicalize_nan_f64, cr_sqrt,
};

use crate::config::{WASM_PAGE_BYTES, WasmSandboxConfig};

/// WASM value type tag.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ValType {
    I32,
    I64,
    F32,
    F64,
}

impl ValType {
    fn from_byte(b: u8) -> KernelResult<Self> {
        match b {
            0x7f => Ok(Self::I32),
            0x7e => Ok(Self::I64),
            0x7d => Ok(Self::F32),
            0x7c => Ok(Self::F64),
            _ => Err(KernelFault::InvalidInput {
                code: "wasm_invalid_valtype",
            }),
        }
    }
}

/// Runtime value inside the deterministic WASM MVP stack machine.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum WasmVal {
    I32(i32),
    I64(i64),
    F32(f32),
    F64(f64),
}

impl WasmVal {
    pub fn as_i32(self) -> KernelResult<i32> {
        match self {
            Self::I32(v) => Ok(v),
            _ => Err(KernelFault::Trap {
                code: "wasm_type_mismatch",
                detail: "expected i32",
            }),
        }
    }

    pub fn as_i64(self) -> KernelResult<i64> {
        match self {
            Self::I64(v) => Ok(v),
            _ => Err(KernelFault::Trap {
                code: "wasm_type_mismatch",
                detail: "expected i64",
            }),
        }
    }

    pub fn as_f32(self) -> KernelResult<f32> {
        match self {
            Self::F32(v) => Ok(v),
            _ => Err(KernelFault::Trap {
                code: "wasm_type_mismatch",
                detail: "expected f32",
            }),
        }
    }

    pub fn as_f64(self) -> KernelResult<f64> {
        match self {
            Self::F64(v) => Ok(v),
            _ => Err(KernelFault::Trap {
                code: "wasm_type_mismatch",
                detail: "expected f64",
            }),
        }
    }

    fn zero_for(ty: ValType) -> Self {
        match ty {
            ValType::I32 => Self::I32(0),
            ValType::I64 => Self::I64(0),
            ValType::F32 => Self::F32(0.0),
            ValType::F64 => Self::F64(0.0),
        }
    }
}

/// Function type signature (`params -> results`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FuncType {
    pub params: Vec<ValType>,
    pub results: Vec<ValType>,
}

/// Audited import entry from a WebAssembly binary's Import section (`id = 2`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WasmImport {
    pub module: String,
    pub name: String,
    pub kind: u8,
}

#[derive(Clone, Debug)]
struct FuncBody {
    locals: Vec<ValType>,
    code: Vec<u8>,
}

/// Decoded WebAssembly 1.0 module.
#[derive(Clone, Debug)]
pub struct WasmModule {
    pub types: Vec<FuncType>,
    pub imports: Vec<WasmImport>,
    pub func_type_indices: Vec<u32>,
    pub initial_mem_pages: u32,
    pub max_mem_pages: Option<u32>,
    pub exports: BTreeMap<String, (u8, u32)>,
    bodies: Vec<FuncBody>,
    data_segments: Vec<(u32, Vec<u8>)>,
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }

    fn read_u8(&mut self) -> KernelResult<u8> {
        let b = *self.bytes.get(self.pos).ok_or(KernelFault::InvalidInput {
            code: "wasm_unexpected_eof",
        })?;
        self.pos += 1;
        Ok(b)
    }

    fn read_bytes(&mut self, n: usize) -> KernelResult<&'a [u8]> {
        if self.pos.checked_add(n).is_none_or(|e| e > self.bytes.len()) {
            return Err(KernelFault::InvalidInput {
                code: "wasm_unexpected_eof",
            });
        }
        let s = &self.bytes[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    fn read_u32_leb(&mut self) -> KernelResult<u32> {
        let mut res = 0u32;
        let mut shift = 0u32;
        for _ in 0..5 {
            let b = self.read_u8()?;
            res |= u32::from(b & 0x7f) << shift;
            if (b & 0x80) == 0 {
                return Ok(res);
            }
            shift += 7;
        }
        Err(KernelFault::InvalidInput {
            code: "wasm_bad_leb128",
        })
    }

    fn read_i32_leb(&mut self) -> KernelResult<i32> {
        let mut res = 0i32;
        let mut shift = 0u32;
        for _ in 0..5 {
            let b = self.read_u8()?;
            res |= i32::from(b & 0x7f) << shift;
            shift += 7;
            if (b & 0x80) == 0 {
                if shift < 32 && (b & 0x40) != 0 {
                    res |= !0i32 << shift;
                }
                return Ok(res);
            }
        }
        Err(KernelFault::InvalidInput {
            code: "wasm_bad_leb128",
        })
    }

    fn read_i64_leb(&mut self) -> KernelResult<i64> {
        let mut res = 0i64;
        let mut shift = 0u32;
        for _ in 0..10 {
            let b = self.read_u8()?;
            res |= i64::from(b & 0x7f) << shift;
            shift += 7;
            if (b & 0x80) == 0 {
                if shift < 64 && (b & 0x40) != 0 {
                    res |= !0i64 << shift;
                }
                return Ok(res);
            }
        }
        Err(KernelFault::InvalidInput {
            code: "wasm_bad_leb128",
        })
    }

    fn read_str(&mut self) -> KernelResult<String> {
        let len = self.read_u32_leb()? as usize;
        let bytes = self.read_bytes(len)?;
        std::str::from_utf8(bytes)
            .map(ToString::to_string)
            .map_err(|_| KernelFault::InvalidInput {
                code: "wasm_invalid_utf8",
            })
    }

    fn read_limits(&mut self) -> KernelResult<(u32, Option<u32>)> {
        let flags = self.read_u8()?;
        let min = self.read_u32_leb()?;
        let max = match flags {
            0x00 => None,
            0x01 => Some(self.read_u32_leb()?),
            _ => {
                return Err(KernelFault::InvalidInput {
                    code: "wasm_invalid_limits",
                });
            }
        };
        Ok((min, max))
    }
}

impl WasmModule {
    /// Parse and validate a WebAssembly 1.0 binary module.
    pub fn parse(wasm_bytes: &[u8]) -> KernelResult<Self> {
        let mut r = Reader::new(wasm_bytes);
        let header = r.read_bytes(8)?;
        if header != b"\0asm\x01\x00\x00\x00" {
            return Err(KernelFault::InvalidInput {
                code: "wasm_bad_magic_or_version",
            });
        }

        let mut types = Vec::new();
        let mut imports = Vec::new();
        let mut func_type_indices = Vec::new();
        let mut initial_mem_pages = 0u32;
        let mut max_mem_pages = None;
        let mut exports = BTreeMap::new();
        let mut bodies = Vec::new();
        let mut data_segments = Vec::new();

        while r.remaining() > 0 {
            let sec_id = r.read_u8()?;
            let sec_len = r.read_u32_leb()? as usize;
            let sec_bytes = r.read_bytes(sec_len)?;
            let mut sr = Reader::new(sec_bytes);

            match sec_id {
                0 => {} // Custom section
                1 => {
                    // Type section
                    let count = sr.read_u32_leb()?;
                    for _ in 0..count {
                        let tag = sr.read_u8()?;
                        if tag != 0x60 {
                            return Err(KernelFault::InvalidInput {
                                code: "wasm_invalid_functype",
                            });
                        }
                        let np = sr.read_u32_leb()?;
                        let mut params = Vec::with_capacity(np as usize);
                        for _ in 0..np {
                            params.push(ValType::from_byte(sr.read_u8()?)?);
                        }
                        let nr = sr.read_u32_leb()?;
                        let mut results = Vec::with_capacity(nr as usize);
                        for _ in 0..nr {
                            results.push(ValType::from_byte(sr.read_u8()?)?);
                        }
                        types.push(FuncType { params, results });
                    }
                }
                2 => {
                    // Import section
                    let count = sr.read_u32_leb()?;
                    for _ in 0..count {
                        let module = sr.read_str()?;
                        let name = sr.read_str()?;
                        let kind = sr.read_u8()?;
                        match kind {
                            0x00 => {
                                let _ = sr.read_u32_leb()?;
                            }
                            0x01 => {
                                let _ = sr.read_u8()?;
                                let _ = sr.read_limits()?;
                            }
                            0x02 => {
                                let _ = sr.read_limits()?;
                            }
                            0x03 => {
                                let _ = sr.read_u8()?;
                                let _ = sr.read_u8()?;
                            }
                            _ => {
                                return Err(KernelFault::InvalidInput {
                                    code: "wasm_invalid_import_kind",
                                });
                            }
                        }
                        imports.push(WasmImport { module, name, kind });
                    }
                }
                3 => {
                    // Function section
                    let count = sr.read_u32_leb()?;
                    for _ in 0..count {
                        func_type_indices.push(sr.read_u32_leb()?);
                    }
                }
                5 => {
                    // Memory section
                    let count = sr.read_u32_leb()?;
                    if count > 1 {
                        return Err(KernelFault::InvalidInput {
                            code: "wasm_multiple_memories_unsupported",
                        });
                    }
                    if count == 1 {
                        let (min_p, max_p) = sr.read_limits()?;
                        initial_mem_pages = min_p;
                        max_mem_pages = max_p;
                    }
                }
                7 => {
                    // Export section
                    let count = sr.read_u32_leb()?;
                    for _ in 0..count {
                        let name = sr.read_str()?;
                        let kind = sr.read_u8()?;
                        let idx = sr.read_u32_leb()?;
                        exports.insert(name, (kind, idx));
                    }
                }
                10 => {
                    // Code section
                    let count = sr.read_u32_leb()?;
                    for _ in 0..count {
                        let body_len = sr.read_u32_leb()? as usize;
                        let body_bytes = sr.read_bytes(body_len)?;
                        let mut br = Reader::new(body_bytes);
                        let local_groups = br.read_u32_leb()?;
                        let mut locals = Vec::new();
                        for _ in 0..local_groups {
                            let n = br.read_u32_leb()?;
                            let ty = ValType::from_byte(br.read_u8()?)?;
                            for _ in 0..n {
                                locals.push(ty);
                            }
                        }
                        let code = body_bytes[br.pos..].to_vec();
                        bodies.push(FuncBody { locals, code });
                    }
                }
                11 => {
                    // Data section (active segments with i32.const offset)
                    let count = sr.read_u32_leb()?;
                    for _ in 0..count {
                        let mode = sr.read_u32_leb()?;
                        if mode != 0 {
                            continue;
                        }
                        let op = sr.read_u8()?;
                        if op != 0x41 {
                            return Err(KernelFault::InvalidInput {
                                code: "wasm_unsupported_data_offset",
                            });
                        }
                        let offset = sr.read_i32_leb()? as u32;
                        let end_op = sr.read_u8()?;
                        if end_op != 0x0b {
                            return Err(KernelFault::InvalidInput {
                                code: "wasm_bad_data_offset_end",
                            });
                        }
                        let len = sr.read_u32_leb()? as usize;
                        let data = sr.read_bytes(len)?.to_vec();
                        data_segments.push((offset, data));
                    }
                }
                _ => {} // Other valid standard sections skipped for pure MVP kernel validation
            }
        }

        if func_type_indices.len() != bodies.len() {
            return Err(KernelFault::InvalidInput {
                code: "wasm_func_code_count_mismatch",
            });
        }

        Ok(Self {
            types,
            imports,
            func_type_indices,
            initial_mem_pages,
            max_mem_pages,
            exports,
            bodies,
            data_segments,
        })
    }
}

/// Inspect all imports declared by a WebAssembly binary module.
pub fn inspect_wasm_imports(wasm_bytes: &[u8]) -> KernelResult<Vec<WasmImport>> {
    Ok(WasmModule::parse(wasm_bytes)?.imports)
}

#[derive(Clone, Copy, Debug)]
struct ControlFrame {
    is_loop: bool,
    start_pc: usize,
    end_pc: usize,
}

/// Deterministic NaN-canonicalizing WebAssembly MVP sandbox instance.
pub struct WasmVm {
    config: WasmSandboxConfig,
    module: WasmModule,
    memory: Vec<u8>,
    pub fuel: FuelMeter,
}

impl WasmVm {
    /// Instantiate a validated WASM module under `WasmSandboxConfig` (`StoreLimits`,
    /// zero-WASI import policy, fuel & epoch ceilings).
    pub fn instantiate(module: WasmModule, config: WasmSandboxConfig) -> KernelResult<Self> {
        config.validate().map_err(|_| KernelFault::InvalidInput {
            code: "insecure_sandbox_config",
        })?;
        if !config.allow_wasi_imports && !module.imports.is_empty() {
            return Err(KernelFault::Trap {
                code: "forbidden_wasm_import",
                detail: "pure verify-kernel guest must declare 0 WASI/env imports",
            });
        }
        let max_pages = config.max_memory_pages();
        if module.initial_mem_pages > max_pages {
            return Err(KernelFault::MemoryLimit {
                requested_bytes: (module.initial_mem_pages as usize).saturating_mul(WASM_PAGE_BYTES),
                allocated_bytes: 0,
                limit_bytes: config.store_memory_limit_bytes,
            });
        }
        let initial_bytes = (module.initial_mem_pages as usize) * WASM_PAGE_BYTES;
        let mut memory = vec![0u8; initial_bytes];
        for (offset, data) in &module.data_segments {
            let start = *offset as usize;
            let end = start.checked_add(data.len()).ok_or(KernelFault::Trap {
                code: "wasm_oob_memory",
                detail: "data segment offset overflow",
            })?;
            if end > memory.len() {
                return Err(KernelFault::Trap {
                    code: "wasm_oob_memory",
                    detail: "data segment exceeds linear memory",
                });
            }
            memory[start..end].copy_from_slice(data);
        }
        let fuel = FuelMeter::with_epoch_deadline(config.fuel_limit, config.epoch_deadline);
        Ok(Self {
            config,
            module,
            memory,
            fuel,
        })
    }

    pub fn memory(&self) -> &[u8] {
        &self.memory
    }

    pub fn memory_pages(&self) -> u32 {
        (self.memory.len() / WASM_PAGE_BYTES) as u32
    }

    /// Invoke an exported function by name with deterministic fuel, epoch, memory,
    /// and NaN-canonicalization enforcement.
    pub fn call_export(&mut self, name: &str, args: &[WasmVal]) -> KernelResult<Vec<WasmVal>> {
        let &(kind, func_idx) = self.module.exports.get(name).ok_or(KernelFault::InvalidInput {
            code: "wasm_export_not_found",
        })?;
        if kind != 0x00 {
            return Err(KernelFault::InvalidInput {
                code: "wasm_export_not_function",
            });
        }
        self.exec_func(func_idx as usize, args, 0)
    }

    fn exec_func(
        &mut self,
        func_idx: usize,
        args: &[WasmVal],
        depth: usize,
    ) -> KernelResult<Vec<WasmVal>> {
        if depth >= self.config.max_call_depth {
            return Err(KernelFault::Trap {
                code: "wasm_call_stack_exhausted",
                detail: "maximum guest call depth exceeded",
            });
        }
        let type_idx = *self
            .module
            .func_type_indices
            .get(func_idx)
            .ok_or(KernelFault::InvalidInput {
                code: "wasm_bad_func_idx",
            })? as usize;
        let ftype = self
            .module
            .types
            .get(type_idx)
            .ok_or(KernelFault::InvalidInput {
                code: "wasm_bad_type_idx",
            })?
            .clone();
        if args.len() != ftype.params.len() {
            return Err(KernelFault::InvalidInput {
                code: "wasm_arity_mismatch",
            });
        }
        let body = self.module.bodies[func_idx].clone();
        let mut locals = Vec::with_capacity(args.len() + body.locals.len());
        locals.extend_from_slice(args);
        for &ty in &body.locals {
            locals.push(WasmVal::zero_for(ty));
        }

        // Precompute matching `end` positions for structured `block` and `loop` frames.
        let end_map = map_block_ends(&body.code)?;
        let mut stack: Vec<WasmVal> = Vec::new();
        let mut frames: Vec<ControlFrame> = vec![ControlFrame {
            is_loop: false,
            start_pc: 0,
            end_pc: body.code.len().saturating_sub(1),
        }];
        let mut pc = 0usize;
        let code = &body.code;

        while pc < code.len() {
            self.fuel.consume(1)?;
            let op = code[pc];
            pc += 1;

            match op {
                0x00 => {
                    return Err(KernelFault::Trap {
                        code: "wasm_unreachable",
                        detail: "guest executed unreachable instruction",
                    });
                }
                0x01 => {} // nop
                0x02 => {
                    // block <blocktype>
                    let block_start = pc - 1;
                    let _bt = read_u8_at(code, &mut pc)?;
                    let end_pc = *end_map.get(&block_start).ok_or(KernelFault::InvalidInput {
                        code: "wasm_unmatched_block",
                    })?;
                    frames.push(ControlFrame {
                        is_loop: false,
                        start_pc: pc,
                        end_pc,
                    });
                }
                0x03 => {
                    // loop <blocktype>
                    let loop_start = pc - 1;
                    let _bt = read_u8_at(code, &mut pc)?;
                    let end_pc = *end_map.get(&loop_start).ok_or(KernelFault::InvalidInput {
                        code: "wasm_unmatched_loop",
                    })?;
                    frames.push(ControlFrame {
                        is_loop: true,
                        start_pc: pc,
                        end_pc,
                    });
                }
                0x0b => {
                    // end
                    frames.pop();
                    if frames.is_empty() {
                        break;
                    }
                }
                0x0c => {
                    // br <label>
                    let label = read_u32_at(code, &mut pc)? as usize;
                    self.branch_to(&mut frames, label, &mut pc)?;
                }
                0x0d => {
                    // br_if <label>
                    let label = read_u32_at(code, &mut pc)? as usize;
                    let cond = pop_val(&mut stack)?.as_i32()?;
                    if cond != 0 {
                        self.branch_to(&mut frames, label, &mut pc)?;
                    }
                }
                0x0f => break, // return
                0x10 => {
                    // call <func_idx>
                    let callee = read_u32_at(code, &mut pc)? as usize;
                    self.fuel.tick_epoch()?;
                    let c_type_idx = *self
                        .module
                        .func_type_indices
                        .get(callee)
                        .ok_or(KernelFault::InvalidInput {
                            code: "wasm_bad_func_idx",
                        })? as usize;
                    let arity = self.module.types[c_type_idx].params.len();
                    if stack.len() < arity {
                        return Err(KernelFault::Trap {
                            code: "wasm_stack_underflow",
                            detail: "insufficient arguments for call",
                        });
                    }
                    let cargs = stack.split_off(stack.len() - arity);
                    let res = self.exec_func(callee, &cargs, depth + 1)?;
                    stack.extend(res);
                }
                0x1a => {
                    let _ = pop_val(&mut stack)?;
                }
                0x20 => {
                    let idx = read_u32_at(code, &mut pc)? as usize;
                    let v = *locals.get(idx).ok_or(KernelFault::InvalidInput {
                        code: "wasm_bad_local_idx",
                    })?;
                    stack.push(v);
                }
                0x21 => {
                    let idx = read_u32_at(code, &mut pc)? as usize;
                    let v = pop_val(&mut stack)?;
                    *locals.get_mut(idx).ok_or(KernelFault::InvalidInput {
                        code: "wasm_bad_local_idx",
                    })? = v;
                }
                0x22 => {
                    let idx = read_u32_at(code, &mut pc)? as usize;
                    let v = *stack.last().ok_or(KernelFault::Trap {
                        code: "wasm_stack_underflow",
                        detail: "local.tee empty stack",
                    })?;
                    *locals.get_mut(idx).ok_or(KernelFault::InvalidInput {
                        code: "wasm_bad_local_idx",
                    })? = v;
                }
                0x28 => {
                    // i32.load align offset
                    let _align = read_u32_at(code, &mut pc)?;
                    let offset = read_u32_at(code, &mut pc)?;
                    let base = pop_val(&mut stack)?.as_i32()? as u32;
                    let addr = (base as usize)
                        .checked_add(offset as usize)
                        .ok_or(KernelFault::Trap {
                            code: "wasm_oob_memory",
                            detail: "i32.load address overflow",
                        })?;
                    let slice = self.memory.get(addr..addr + 4).ok_or(KernelFault::Trap {
                        code: "wasm_oob_memory",
                        detail: "i32.load out of linear memory bounds",
                    })?;
                    let v = i32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]);
                    stack.push(WasmVal::I32(v));
                }
                0x36 => {
                    // i32.store align offset
                    let _align = read_u32_at(code, &mut pc)?;
                    let offset = read_u32_at(code, &mut pc)?;
                    let val = pop_val(&mut stack)?.as_i32()?;
                    let base = pop_val(&mut stack)?.as_i32()? as u32;
                    let addr = (base as usize)
                        .checked_add(offset as usize)
                        .ok_or(KernelFault::Trap {
                            code: "wasm_oob_memory",
                            detail: "i32.store address overflow",
                        })?;
                    let slice = self.memory.get_mut(addr..addr + 4).ok_or(KernelFault::Trap {
                        code: "wasm_oob_memory",
                        detail: "i32.store out of linear memory bounds",
                    })?;
                    slice.copy_from_slice(&val.to_le_bytes());
                }
                0x3f => {
                    // memory.size
                    let _mem_idx = read_u8_at(code, &mut pc)?;
                    stack.push(WasmVal::I32(self.memory_pages() as i32));
                }
                0x40 => {
                    // memory.grow
                    let _mem_idx = read_u8_at(code, &mut pc)?;
                    let delta = pop_val(&mut stack)?.as_i32()? as u32;
                    let old_pages = self.memory_pages();
                    let new_pages = old_pages.checked_add(delta);
                    let max_allowed = self
                        .module
                        .max_mem_pages
                        .map_or(self.config.max_memory_pages(), |m| {
                            m.min(self.config.max_memory_pages())
                        });
                    match new_pages {
                        Some(np) if np <= max_allowed => {
                            let new_bytes = (np as usize) * WASM_PAGE_BYTES;
                            self.memory.resize(new_bytes, 0);
                            stack.push(WasmVal::I32(old_pages as i32));
                        }
                        _ => {
                            // Fail-closed StoreLimits rejection!
                            return Err(KernelFault::MemoryLimit {
                                requested_bytes: (delta as usize).saturating_mul(WASM_PAGE_BYTES),
                                allocated_bytes: self.memory.len(),
                                limit_bytes: self.config.store_memory_limit_bytes,
                            });
                        }
                    }
                }
                0x41 => {
                    let v = read_i32_at(code, &mut pc)?;
                    stack.push(WasmVal::I32(v));
                }
                0x42 => {
                    let v = read_i64_at(code, &mut pc)?;
                    stack.push(WasmVal::I64(v));
                }
                0x43 => {
                    let bytes = read_slice_at(code, &mut pc, 4)?;
                    let v = f32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
                    stack.push(WasmVal::F32(v));
                }
                0x44 => {
                    let bytes = read_slice_at(code, &mut pc, 8)?;
                    let v = f64::from_le_bytes([
                        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6],
                        bytes[7],
                    ]);
                    stack.push(WasmVal::F64(v));
                }
                0x45 => {
                    let a = pop_val(&mut stack)?.as_i32()?;
                    stack.push(WasmVal::I32(i32::from(a == 0)));
                }
                0x46 => {
                    let b = pop_val(&mut stack)?.as_i32()?;
                    let a = pop_val(&mut stack)?.as_i32()?;
                    stack.push(WasmVal::I32(i32::from(a == b)));
                }
                0x47 => {
                    let b = pop_val(&mut stack)?.as_i32()?;
                    let a = pop_val(&mut stack)?.as_i32()?;
                    stack.push(WasmVal::I32(i32::from(a != b)));
                }
                0x48 => {
                    let b = pop_val(&mut stack)?.as_i32()?;
                    let a = pop_val(&mut stack)?.as_i32()?;
                    stack.push(WasmVal::I32(i32::from(a < b)));
                }
                0x4a => {
                    let b = pop_val(&mut stack)?.as_i32()?;
                    let a = pop_val(&mut stack)?.as_i32()?;
                    stack.push(WasmVal::I32(i32::from(a > b)));
                }
                0x6a => {
                    let b = pop_val(&mut stack)?.as_i32()?;
                    let a = pop_val(&mut stack)?.as_i32()?;
                    stack.push(WasmVal::I32(a.wrapping_add(b)));
                }
                0x6b => {
                    let b = pop_val(&mut stack)?.as_i32()?;
                    let a = pop_val(&mut stack)?.as_i32()?;
                    stack.push(WasmVal::I32(a.wrapping_sub(b)));
                }
                0x6c => {
                    let b = pop_val(&mut stack)?.as_i32()?;
                    let a = pop_val(&mut stack)?.as_i32()?;
                    stack.push(WasmVal::I32(a.wrapping_mul(b)));
                }
                0x6d => {
                    // i32.div_s (traps on /0 and INT_MIN/-1)
                    let b = pop_val(&mut stack)?.as_i32()?;
                    let a = pop_val(&mut stack)?.as_i32()?;
                    if b == 0 {
                        return Err(KernelFault::Trap {
                            code: "wasm_div_by_zero",
                            detail: "integer divide by zero",
                        });
                    }
                    if a == i32::MIN && b == -1 {
                        return Err(KernelFault::Trap {
                            code: "wasm_integer_overflow",
                            detail: "i32.div_s overflow",
                        });
                    }
                    stack.push(WasmVal::I32(a / b));
                }
                0x92 => {
                    let b = pop_val(&mut stack)?.as_f32()?;
                    let a = pop_val(&mut stack)?.as_f32()?;
                    stack.push(WasmVal::F32(self.canon_f32(a + b)));
                }
                0xa0 => {
                    let b = pop_val(&mut stack)?.as_f64()?;
                    let a = pop_val(&mut stack)?.as_f64()?;
                    stack.push(WasmVal::F64(self.canon_f64(a + b)));
                }
                0xa1 => {
                    let b = pop_val(&mut stack)?.as_f64()?;
                    let a = pop_val(&mut stack)?.as_f64()?;
                    stack.push(WasmVal::F64(self.canon_f64(a - b)));
                }
                0xa2 => {
                    let b = pop_val(&mut stack)?.as_f64()?;
                    let a = pop_val(&mut stack)?.as_f64()?;
                    stack.push(WasmVal::F64(self.canon_f64(a * b)));
                }
                0xa3 => {
                    let b = pop_val(&mut stack)?.as_f64()?;
                    let a = pop_val(&mut stack)?.as_f64()?;
                    stack.push(WasmVal::F64(self.canon_f64(a / b)));
                }
                0x9f => {
                    // f64.sqrt (deterministic pure-Rust cr_sqrt + canonical NaN)
                    let a = pop_val(&mut stack)?.as_f64()?;
                    stack.push(WasmVal::F64(self.canon_f64(cr_sqrt(a))));
                }
                0xbd => {
                    // i64.reinterpret_f64
                    let a = pop_val(&mut stack)?.as_f64()?;
                    stack.push(WasmVal::I64(a.to_bits() as i64));
                }
                0xbf => {
                    // f64.reinterpret_i64
                    let a = pop_val(&mut stack)?.as_i64()?;
                    stack.push(WasmVal::F64(f64::from_bits(a as u64)));
                }
                _ => {
                    return Err(KernelFault::Trap {
                        code: "wasm_unsupported_opcode",
                        detail: "unmodeled WASM opcode fails closed",
                    });
                }
            }
        }

        let want = ftype.results.len();
        if stack.len() < want {
            return Err(KernelFault::Trap {
                code: "wasm_stack_underflow",
                detail: "missing return values",
            });
        }
        Ok(stack.split_off(stack.len() - want))
    }

    fn canon_f32(&self, v: f32) -> f32 {
        if self.config.cranelift_nan_canonicalization {
            canonicalize_nan_f32(v)
        } else {
            v
        }
    }

    fn canon_f64(&self, v: f64) -> f64 {
        if self.config.cranelift_nan_canonicalization {
            canonicalize_nan_f64(v)
        } else {
            v
        }
    }

    fn branch_to(
        &mut self,
        frames: &mut Vec<ControlFrame>,
        label: usize,
        pc: &mut usize,
    ) -> KernelResult<()> {
        if label >= frames.len() {
            return Err(KernelFault::InvalidInput {
                code: "wasm_bad_branch_label",
            });
        }
        let target_idx = frames.len() - 1 - label;
        let target = frames[target_idx];
        if target.is_loop {
            // Backward loop edge: cooperative epoch check!
            self.fuel.tick_epoch()?;
            frames.truncate(target_idx + 1);
            *pc = target.start_pc;
        } else {
            frames.truncate(target_idx);
            *pc = target.end_pc + 1;
        }
        Ok(())
    }
}

fn pop_val(stack: &mut Vec<WasmVal>) -> KernelResult<WasmVal> {
    stack.pop().ok_or(KernelFault::Trap {
        code: "wasm_stack_underflow",
        detail: "operand stack empty",
    })
}

fn read_u8_at(code: &[u8], pc: &mut usize) -> KernelResult<u8> {
    let b = *code.get(*pc).ok_or(KernelFault::InvalidInput {
        code: "wasm_unexpected_eof",
    })?;
    *pc += 1;
    Ok(b)
}

fn read_slice_at<'a>(code: &'a [u8], pc: &mut usize, len: usize) -> KernelResult<&'a [u8]> {
    if pc.checked_add(len).is_none_or(|e| e > code.len()) {
        return Err(KernelFault::InvalidInput {
            code: "wasm_unexpected_eof",
        });
    }
    let s = &code[*pc..*pc + len];
    *pc += len;
    Ok(s)
}

fn read_u32_at(code: &[u8], pc: &mut usize) -> KernelResult<u32> {
    let mut r = Reader {
        bytes: code,
        pos: *pc,
    };
    let v = r.read_u32_leb()?;
    *pc = r.pos;
    Ok(v)
}

fn read_i32_at(code: &[u8], pc: &mut usize) -> KernelResult<i32> {
    let mut r = Reader {
        bytes: code,
        pos: *pc,
    };
    let v = r.read_i32_leb()?;
    *pc = r.pos;
    Ok(v)
}

fn read_i64_at(code: &[u8], pc: &mut usize) -> KernelResult<i64> {
    let mut r = Reader {
        bytes: code,
        pos: *pc,
    };
    let v = r.read_i64_leb()?;
    *pc = r.pos;
    Ok(v)
}

fn map_block_ends(code: &[u8]) -> KernelResult<BTreeMap<usize, usize>> {
    let mut map = BTreeMap::new();
    let mut stack: Vec<usize> = Vec::new();
    let mut pc = 0usize;
    while pc < code.len() {
        let start = pc;
        let op = code[pc];
        pc += 1;
        match op {
            0x02 | 0x03 => {
                let _bt = read_u8_at(code, &mut pc)?;
                stack.push(start);
            }
            0x0b => {
                if let Some(open_pc) = stack.pop() {
                    map.insert(open_pc, start);
                }
            }
            0x0c | 0x0d | 0x10 | 0x20 | 0x21 | 0x22 => {
                let _ = read_u32_at(code, &mut pc)?;
            }
            0x28 | 0x36 => {
                let _ = read_u32_at(code, &mut pc)?;
                let _ = read_u32_at(code, &mut pc)?;
            }
            0x3f | 0x40 => {
                let _ = read_u8_at(code, &mut pc)?;
            }
            0x41 => {
                let _ = read_i32_at(code, &mut pc)?;
            }
            0x42 => {
                let _ = read_i64_at(code, &mut pc)?;
            }
            0x43 => {
                let _ = read_slice_at(code, &mut pc, 4)?;
            }
            0x44 => {
                let _ = read_slice_at(code, &mut pc, 8)?;
            }
            _ => {}
        }
    }
    Ok(map)
}

/// Spec-compliant WebAssembly 1.0 binary encoder for deterministic guest test fixtures.
pub mod builder {
    use super::ValType;

    fn push_u32_leb(out: &mut Vec<u8>, mut v: u32) {
        loop {
            let mut b = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
            }
            out.push(b);
            if v == 0 {
                break;
            }
        }
    }

    fn push_str(out: &mut Vec<u8>, s: &str) {
        push_u32_leb(out, s.len() as u32);
        out.extend_from_slice(s.as_bytes());
    }

    fn push_section(out: &mut Vec<u8>, id: u8, payload: &[u8]) {
        out.push(id);
        push_u32_leb(out, payload.len() as u32);
        out.extend_from_slice(payload);
    }

    fn val_byte(t: ValType) -> u8 {
        match t {
            ValType::I32 => 0x7f,
            ValType::I64 => 0x7e,
            ValType::F32 => 0x7d,
            ValType::F64 => 0x7c,
        }
    }

    /// Encode a single-export, zero-import WebAssembly 1.0 binary module.
    pub fn single_func_module(
        export_name: &str,
        params: &[ValType],
        results: &[ValType],
        initial_pages: u32,
        code_body: &[u8],
    ) -> Vec<u8> {
        let mut wasm = b"\0asm\x01\x00\x00\x00".to_vec();

        // Type section (id=1)
        let mut sec_type = Vec::new();
        push_u32_leb(&mut sec_type, 1);
        sec_type.push(0x60);
        push_u32_leb(&mut sec_type, params.len() as u32);
        for &p in params {
            sec_type.push(val_byte(p));
        }
        push_u32_leb(&mut sec_type, results.len() as u32);
        for &r in results {
            sec_type.push(val_byte(r));
        }
        push_section(&mut wasm, 1, &sec_type);

        // Function section (id=3)
        let mut sec_fn = Vec::new();
        push_u32_leb(&mut sec_fn, 1);
        push_u32_leb(&mut sec_fn, 0);
        push_section(&mut wasm, 3, &sec_fn);

        // Memory section (id=5)
        if initial_pages > 0 {
            let mut sec_mem = Vec::new();
            push_u32_leb(&mut sec_mem, 1);
            sec_mem.push(0x00);
            push_u32_leb(&mut sec_mem, initial_pages);
            push_section(&mut wasm, 5, &sec_mem);
        }

        // Export section (id=7)
        let mut sec_exp = Vec::new();
        push_u32_leb(&mut sec_exp, 1);
        push_str(&mut sec_exp, export_name);
        sec_exp.push(0x00);
        push_u32_leb(&mut sec_exp, 0);
        push_section(&mut wasm, 7, &sec_exp);

        // Code section (id=10)
        let mut body = Vec::new();
        push_u32_leb(&mut body, 0); // 0 local groups
        body.extend_from_slice(code_body);
        body.push(0x0b); // end

        let mut sec_code = Vec::new();
        push_u32_leb(&mut sec_code, 1);
        push_u32_leb(&mut sec_code, body.len() as u32);
        sec_code.extend_from_slice(&body);
        push_section(&mut wasm, 10, &sec_code);

        wasm
    }

    /// Encode a WebAssembly module that illegally imports a WASI function (`wasi_snapshot_preview1::fd_write`).
    pub fn forbidden_wasi_import_module() -> Vec<u8> {
        let mut wasm = b"\0asm\x01\x00\x00\x00".to_vec();
        // Type 0: () -> ()
        push_section(&mut wasm, 1, &[1, 0x60, 0, 0]);
        // Import section (id=2): wasi_snapshot_preview1::fd_write (func type 0)
        let mut sec_imp = Vec::new();
        push_u32_leb(&mut sec_imp, 1);
        push_str(&mut sec_imp, "wasi_snapshot_preview1");
        push_str(&mut sec_imp, "fd_write");
        sec_imp.push(0x00);
        push_u32_leb(&mut sec_imp, 0);
        push_section(&mut wasm, 2, &sec_imp);
        wasm
    }

    /// Valid zero-import `.wasm` guest adding two `f64` values (tests NaN canonicalization!).
    pub fn nan_add_f64_module() -> Vec<u8> {
        single_func_module(
            "add_f64",
            &[ValType::F64, ValType::F64],
            &[ValType::F64],
            1,
            &[
                0x20, 0x00, // local.get 0
                0x20, 0x01, // local.get 1
                0xa0, // f64.add
            ],
        )
    }

    /// Infinite loop `.wasm` guest (triggers `FuelExhausted` or `EpochInterrupted`).
    pub fn infinite_loop_module() -> Vec<u8> {
        single_func_module(
            "spin",
            &[],
            &[],
            1,
            &[
                0x03, 0x40, // loop (void)
                0x0c, 0x00, // br 0
                0x0b, // end
            ],
        )
    }

    /// Deliberate `unreachable` trap `.wasm` guest.
    pub fn unreachable_trap_module() -> Vec<u8> {
        single_func_module("trap", &[], &[], 1, &[0x00])
    }

    /// Deliberate integer divide-by-zero trap `.wasm` guest.
    pub fn div_by_zero_trap_module() -> Vec<u8> {
        single_func_module(
            "div0",
            &[],
            &[ValType::I32],
            1,
            &[
                0x41, 0x07, // i32.const 7
                0x41, 0x00, // i32.const 0
                0x6d, // i32.div_s
            ],
        )
    }

    /// Deliberate OOB linear memory load `.wasm` guest (reads offset 70,000 in 1-page 64 KiB memory).
    pub fn oob_memory_trap_module() -> Vec<u8> {
        let mut code = vec![0x41, 0x00, 0x28, 0x02]; // i32.const 0; i32.load align=2 offset=...
        push_u32_leb(&mut code, 70_000);
        single_func_module("oob", &[], &[ValType::I32], 1, &code)
    }

    /// Memory-bomb `.wasm` guest attempting `memory.grow(delta_pages)`.
    pub fn memory_grow_bomb_module(initial_pages: u32, grow_pages: u32) -> Vec<u8> {
        let mut code = vec![0x41];
        // signed LEB128 positive small/medium int (<= 16 MiB = 256 pages fits cleanly)
        let mut v = grow_pages as i32;
        loop {
            let mut b = (v & 0x7f) as u8;
            v >>= 7;
            let done = (v == 0 && (b & 0x40) == 0) || (v == -1 && (b & 0x40) != 0);
            if !done {
                b |= 0x80;
            }
            code.push(b);
            if done {
                break;
            }
        }
        code.push(0x40); // memory.grow
        code.push(0x00); // mem 0
        single_func_module("grow", &[], &[ValType::I32], initial_pages, &code)
    }
}
