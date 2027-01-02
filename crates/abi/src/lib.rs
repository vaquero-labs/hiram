//! Versioned C99 client ABI (`libhiram_client.a` / `libhiram_client.dylib` / `libhiram_client.so`).
//!
//! Safety guarantees:
//! - Opaque handles backed by an internal validated registry (NULL, bogus, and double-released
//!   handles deterministically return `HIRAM_ERR_INVALID_HANDLE` without UB).
//! - Every `extern "C"` entry point catches panics via `std::panic::catch_unwind` (never unwinds
//!   across FFI).
//! - Explicit allocator ownership (`hiram_free_buffer`, `hiram_free_error`, `hiram_client_release`).
//! - Zero CAD/slicer/SQLite engine linkage in the caller's process.
#![deny(unsafe_op_in_unsafe_fn)]
#![allow(clippy::missing_safety_doc)]

mod transport;

use crate::transport::{AbiError, ClientBackend, StatusCode};
use std::collections::BTreeMap;
use std::ffi::{CString, c_char};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

pub const HIRAM_ABI_VERSION_MAJOR: u32 = 1;
pub const HIRAM_ABI_VERSION_MINOR: u32 = 3;
const ABI_VERSION_CSTR: &[u8] = b"1.3.0\0";

/// Opaque client handle type exposed in `hiram.h`.
#[repr(C)]
pub struct hiram_client_t {
    _private: [u8; 0],
}

/// Owned byte buffer returned by ABI calls; release with `hiram_free_buffer`.
#[repr(C)]
pub struct hiram_buffer_t {
    pub data: *mut u8,
    pub len: usize,
}

/// Structured error returned by ABI calls; release strings with `hiram_free_error`.
#[repr(C)]
pub struct hiram_error_t {
    pub status: i32,
    pub http_status: u16,
    pub retryable: u8,
    pub _reserved: u8,
    pub code: *mut c_char,
    pub message: *mut c_char,
}

static NEXT_HANDLE_ID: AtomicUsize = AtomicUsize::new(1);
static HANDLES: OnceLock<Mutex<BTreeMap<usize, Arc<ClientBackend>>>> = OnceLock::new();

fn registry() -> &'static Mutex<BTreeMap<usize, Arc<ClientBackend>>> {
    HANDLES.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn insert_handle(client: ClientBackend) -> *mut hiram_client_t {
    // Use an aligned non-zero synthetic token ID (never dereferenced!).
    let id = NEXT_HANDLE_ID.fetch_add(1, Ordering::Relaxed) << 3;
    registry().lock().unwrap().insert(id, Arc::new(client));
    id as *mut hiram_client_t
}

fn lookup_handle(ptr: *mut hiram_client_t) -> Result<Arc<ClientBackend>, AbiError> {
    if ptr.is_null() {
        return Err(AbiError::new(
            StatusCode::InvalidHandle,
            0,
            false,
            "invalid_handle",
            "NULL hiram_client_t handle",
        ));
    }
    let id = ptr as usize;
    registry().lock().unwrap().get(&id).cloned().ok_or_else(|| {
        AbiError::new(
            StatusCode::InvalidHandle,
            0,
            false,
            "invalid_handle",
            "unknown or already released hiram_client_t handle",
        )
    })
}

fn remove_handle(ptr: *mut hiram_client_t) -> bool {
    if ptr.is_null() {
        return false;
    }
    let id = ptr as usize;
    registry().lock().unwrap().remove(&id).is_some()
}

/// SAFETY: caller must pass a valid pointer for `len` bytes when `len > 0`.
unsafe fn read_utf8<'a>(ptr: *const c_char, len: usize, field: &str) -> Result<&'a str, AbiError> {
    if len == 0 {
        return Ok("");
    }
    if ptr.is_null() {
        return Err(AbiError::new(
            StatusCode::InvalidArg,
            0,
            false,
            "invalid_arg",
            format!("NULL pointer for non-empty `{field}`"),
        ));
    }
    // SAFETY: pointer is non-null and caller guarantees `len` readable bytes.
    let bytes = unsafe { std::slice::from_raw_parts(ptr.cast::<u8>(), len) };
    std::str::from_utf8(bytes).map_err(|_| {
        AbiError::new(
            StatusCode::InvalidArg,
            0,
            false,
            "invalid_arg",
            format!("non-UTF-8 bytes in `{field}`"),
        )
    })
}

/// SAFETY: caller must pass a valid pointer for `len` bytes when `len > 0`.
unsafe fn read_bytes<'a>(ptr: *const u8, len: usize, field: &str) -> Result<&'a [u8], AbiError> {
    if len == 0 {
        return Ok(&[]);
    }
    if ptr.is_null() {
        return Err(AbiError::new(
            StatusCode::InvalidArg,
            0,
            false,
            "invalid_arg",
            format!("NULL pointer for non-empty `{field}`"),
        ));
    }
    // SAFETY: pointer is non-null and caller guarantees `len` readable bytes.
    Ok(unsafe { std::slice::from_raw_parts(ptr, len) })
}

fn alloc_c_string(s: &str) -> *mut c_char {
    let sanitized = s.replace('\0', " ");
    match CString::new(sanitized) {
        Ok(c) => c.into_raw(),
        Err(_) => ptr::null_mut(),
    }
}

/// SAFETY: `out_err`, if non-null, must point to writable `hiram_error_t`.
unsafe fn clear_error(out_err: *mut hiram_error_t) {
    if !out_err.is_null() {
        // SAFETY: valid writable pointer guaranteed by caller.
        unsafe {
            *out_err = hiram_error_t {
                status: StatusCode::Ok as i32,
                http_status: 0,
                retryable: 0,
                _reserved: 0,
                code: ptr::null_mut(),
                message: ptr::null_mut(),
            };
        }
    }
}

/// SAFETY: `out_err`, if non-null, must point to writable `hiram_error_t`.
unsafe fn write_error(out_err: *mut hiram_error_t, err: &AbiError) -> i32 {
    if !out_err.is_null() {
        // SAFETY: valid writable pointer guaranteed by caller.
        unsafe {
            *out_err = hiram_error_t {
                status: err.status as i32,
                http_status: err.http_status,
                retryable: u8::from(err.retryable),
                _reserved: 0,
                code: alloc_c_string(&err.code),
                message: alloc_c_string(&err.message),
            };
        }
    }
    err.status as i32
}

/// Ensure `out_buf` is non-null BEFORE performing network/worker side effects.
fn require_out_buf(out_buf: *mut hiram_buffer_t) -> Result<(), AbiError> {
    if out_buf.is_null() {
        return Err(AbiError::new(
            StatusCode::InvalidArg,
            0,
            false,
            "invalid_arg",
            "NULL out_buf pointer",
        ));
    }
    Ok(())
}

/// SAFETY: `out_buf` must be a valid writable pointer.
unsafe fn write_buffer(out_buf: *mut hiram_buffer_t, bytes: Vec<u8>) -> Result<(), AbiError> {
    require_out_buf(out_buf)?;
    let boxed: Box<[u8]> = bytes.into_boxed_slice();
    let len = boxed.len();
    let raw = if len == 0 {
        drop(boxed);
        ptr::null_mut()
    } else {
        Box::into_raw(boxed).cast::<u8>()
    };
    // SAFETY: out_buf is non-null writable storage.
    unsafe {
        (*out_buf).data = raw;
        (*out_buf).len = len;
    }
    Ok(())
}

/// Execute an FFI operation inside `catch_unwind` so panics NEVER cross the C ABI boundary.
unsafe fn ffi_guard(
    out_err: *mut hiram_error_t,
    f: impl FnOnce() -> Result<(), AbiError>,
) -> i32 {
    // SAFETY: out_err contract forwarded from extern "C" caller.
    unsafe { clear_error(out_err) };
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(())) => StatusCode::Ok as i32,
        Ok(Err(err)) => unsafe { write_error(out_err, &err) },
        Err(_) => {
            let err = AbiError::new(
                StatusCode::Panic,
                0,
                false,
                "internal_panic",
                "internal panic caught at FFI boundary",
            );
            unsafe { write_error(out_err, &err) }
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn hiram_abi_version_major() -> u32 {
    HIRAM_ABI_VERSION_MAJOR
}

#[unsafe(no_mangle)]
pub extern "C" fn hiram_abi_version_minor() -> u32 {
    HIRAM_ABI_VERSION_MINOR
}

#[unsafe(no_mangle)]
pub extern "C" fn hiram_abi_version_string() -> *const c_char {
    ABI_VERSION_CSTR.as_ptr().cast::<c_char>()
}

/// Release a buffer allocated by `libhiram_client`. Safe on NULL or already-freed buffers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hiram_free_buffer(buf: *mut hiram_buffer_t) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if buf.is_null() {
            return;
        }
        // SAFETY: caller passes a `hiram_buffer_t` previously populated by this library.
        unsafe {
            let data = (*buf).data;
            let len = (*buf).len;
            (*buf).data = ptr::null_mut();
            (*buf).len = 0;
            if !data.is_null() && len > 0 {
                let slice_ptr = ptr::slice_from_raw_parts_mut(data, len);
                let _ = Box::from_raw(slice_ptr);
            }
        }
    }));
}

/// Release error strings allocated by `libhiram_client`. Safe on NULL or zeroed errors.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hiram_free_error(err: *mut hiram_error_t) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if err.is_null() {
            return;
        }
        // SAFETY: caller passes a `hiram_error_t` populated by this library.
        unsafe {
            if !(*err).code.is_null() {
                let _ = CString::from_raw((*err).code);
                (*err).code = ptr::null_mut();
            }
            if !(*err).message.is_null() {
                let _ = CString::from_raw((*err).message);
                (*err).message = ptr::null_mut();
            }
        }
    }));
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hiram_client_new_http(
    base_url: *const c_char,
    base_url_len: usize,
    bearer_token: *const c_char,
    bearer_token_len: usize,
    timeout_ms: u64,
    out_client: *mut *mut hiram_client_t,
    out_err: *mut hiram_error_t,
) -> i32 {
    unsafe {
        ffi_guard(out_err, || {
            if out_client.is_null() {
                return Err(AbiError::new(
                    StatusCode::InvalidArg,
                    0,
                    false,
                    "invalid_arg",
                    "NULL out_client pointer",
                ));
            }
            *out_client = ptr::null_mut();
            let url = read_utf8(base_url, base_url_len, "base_url")?;
            let tok = read_utf8(bearer_token, bearer_token_len, "bearer_token")?;
            let backend = ClientBackend::new_http(url, tok, timeout_ms)?;
            *out_client = insert_handle(backend);
            Ok(())
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hiram_client_new_uds(
    socket_path: *const c_char,
    socket_path_len: usize,
    authority: *const c_char,
    authority_len: usize,
    timeout_ms: u64,
    out_client: *mut *mut hiram_client_t,
    out_err: *mut hiram_error_t,
) -> i32 {
    unsafe {
        ffi_guard(out_err, || {
            if out_client.is_null() {
                return Err(AbiError::new(
                    StatusCode::InvalidArg,
                    0,
                    false,
                    "invalid_arg",
                    "NULL out_client pointer",
                ));
            }
            *out_client = ptr::null_mut();
            let sock = read_utf8(socket_path, socket_path_len, "socket_path")?;
            let auth = read_utf8(authority, authority_len, "authority")?;
            let backend = ClientBackend::new_uds(sock, auth, timeout_ms)?;
            *out_client = insert_handle(backend);
            Ok(())
        })
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn hiram_client_release(client: *mut hiram_client_t) -> i32 {
    match catch_unwind(AssertUnwindSafe(|| remove_handle(client))) {
        Ok(true) => StatusCode::Ok as i32,
        Ok(false) => StatusCode::InvalidHandle as i32,
        Err(_) => StatusCode::Panic as i32,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hiram_capabilities(
    client: *mut hiram_client_t,
    out_json: *mut hiram_buffer_t,
    out_err: *mut hiram_error_t,
) -> i32 {
    unsafe {
        ffi_guard(out_err, || {
            require_out_buf(out_json)?;
            let c = lookup_handle(client)?;
            let bytes = c.capabilities()?;
            write_buffer(out_json, bytes)
        })
    }
}

// Path variants read a bounded regular file on the caller's machine. A path
// never enters the gateway request, manifest, or worker process.
fn read_step_path(path: &str) -> Result<Vec<u8>, AbiError> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let invalid = |message: String| AbiError::new(
        StatusCode::InvalidArg, 0, false, "bad_step_file", message,
    );
    let file = std::fs::File::options().read(true).custom_flags(libc::O_NONBLOCK)
        .open(path).map_err(|e| invalid(e.to_string()))?;
    let meta = file.metadata().map_err(|e| invalid(e.to_string()))?;
    let limit = hiram_wire::CAM_MAX_INPUT;
    if !meta.is_file() || meta.len() == 0 || meta.len() > limit as u64 {
        return Err(invalid("expected nonempty regular STEP file up to 64 MiB".into()));
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.take(limit as u64 + 1).read_to_end(&mut bytes).map_err(|e| invalid(e.to_string()))?;
    if bytes.is_empty() || bytes.len() > limit {
        return Err(invalid("invalid STEP file length".into()));
    }
    Ok(bytes)
}

macro_rules! step_path_op {
    ($symbol:ident, $method:ident $(, $opt:ident, $len:ident)?) => {
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $symbol(
            client: *mut hiram_client_t,
            key: *const c_char,
            key_len: usize,
            path: *const c_char,
            path_len: usize,
            $($opt: *const c_char, $len: usize,)?
            out_json: *mut hiram_buffer_t,
            out_err: *mut hiram_error_t,
        ) -> i32 {
            unsafe {
                ffi_guard(out_err, || {
                    require_out_buf(out_json)?;
                    let c = lookup_handle(client)?;
                    let k = read_utf8(key, key_len, "key")?;
                    let step = read_step_path(read_utf8(path, path_len, "path")?)?;
                    let bytes = c.$method(k, &step $(, read_utf8($opt, $len, stringify!($opt))?)?)?;
                    write_buffer(out_json, bytes)
                })
            }
        }
    };
}

step_path_op!(hiram_submit_file_analyze_path, file_analyze);
step_path_op!(hiram_submit_file_volume_path, file_volume);
step_path_op!(hiram_submit_file_surface_area_path, file_surface_area);
step_path_op!(hiram_submit_file_mass_path, file_mass, density_json, density_json_len);
step_path_op!(hiram_submit_file_center_of_mass_path, file_center_of_mass, density_json, density_json_len);
step_path_op!(hiram_submit_file_convert_path, convert_step_path, target_format, target_format_len);

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hiram_submit_file_analyze(
    client: *mut hiram_client_t,
    key: *const c_char,
    key_len: usize,
    step_data: *const u8,
    step_len: usize,
    out_json: *mut hiram_buffer_t,
    out_err: *mut hiram_error_t,
) -> i32 {
    unsafe {
        ffi_guard(out_err, || {
            require_out_buf(out_json)?;
            let c = lookup_handle(client)?;
            let k = read_utf8(key, key_len, "key")?;
            let step = read_bytes(step_data, step_len, "step_data")?;
            let bytes = c.file_analyze(k, step)?;
            write_buffer(out_json, bytes)
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hiram_submit_file_volume(
    client: *mut hiram_client_t,
    key: *const c_char,
    key_len: usize,
    step_data: *const u8,
    step_len: usize,
    out_json: *mut hiram_buffer_t,
    out_err: *mut hiram_error_t,
) -> i32 {
    unsafe {
        ffi_guard(out_err, || {
            require_out_buf(out_json)?;
            let c = lookup_handle(client)?;
            let k = read_utf8(key, key_len, "key")?;
            let step = read_bytes(step_data, step_len, "step_data")?;
            let bytes = c.file_volume(k, step)?;
            write_buffer(out_json, bytes)
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hiram_submit_file_surface_area(
    client: *mut hiram_client_t,
    key: *const c_char,
    key_len: usize,
    step_data: *const u8,
    step_len: usize,
    out_json: *mut hiram_buffer_t,
    out_err: *mut hiram_error_t,
) -> i32 {
    unsafe {
        ffi_guard(out_err, || {
            require_out_buf(out_json)?;
            let c = lookup_handle(client)?;
            let k = read_utf8(key, key_len, "key")?;
            let step = read_bytes(step_data, step_len, "step_data")?;
            let bytes = c.file_surface_area(k, step)?;
            write_buffer(out_json, bytes)
        })
    }
}

/// C ABI v1.1: submit density-qualified STEP mass (`POST /v1/file/mass`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hiram_submit_file_mass(
    client: *mut hiram_client_t,
    key: *const c_char,
    key_len: usize,
    step_data: *const u8,
    step_len: usize,
    density_json: *const c_char,
    density_json_len: usize,
    out_json: *mut hiram_buffer_t,
    out_err: *mut hiram_error_t,
) -> i32 {
    unsafe {
        ffi_guard(out_err, || {
            require_out_buf(out_json)?;
            let c = lookup_handle(client)?;
            let k = read_utf8(key, key_len, "key")?;
            let step = read_bytes(step_data, step_len, "step_data")?;
            let density = read_utf8(density_json, density_json_len, "density_json")?;
            let bytes = c.file_mass(k, step, density)?;
            write_buffer(out_json, bytes)
        })
    }
}

/// C ABI v1.1: submit density-qualified STEP center of mass (`POST /v1/file/center-of-mass`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hiram_submit_file_center_of_mass(
    client: *mut hiram_client_t,
    key: *const c_char,
    key_len: usize,
    step_data: *const u8,
    step_len: usize,
    density_json: *const c_char,
    density_json_len: usize,
    out_json: *mut hiram_buffer_t,
    out_err: *mut hiram_error_t,
) -> i32 {
    unsafe {
        ffi_guard(out_err, || {
            require_out_buf(out_json)?;
            let c = lookup_handle(client)?;
            let k = read_utf8(key, key_len, "key")?;
            let step = read_bytes(step_data, step_len, "step_data")?;
            let density = read_utf8(density_json, density_json_len, "density_json")?;
            let bytes = c.file_center_of_mass(k, step, density)?;
            write_buffer(out_json, bytes)
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hiram_submit_file_convert(
    client: *mut hiram_client_t,
    key: *const c_char,
    key_len: usize,
    target_format: *const c_char,
    target_format_len: usize,
    step_data: *const u8,
    step_len: usize,
    source_analysis_key: *const c_char,
    source_analysis_key_len: usize,
    out_json: *mut hiram_buffer_t,
    out_err: *mut hiram_error_t,
) -> i32 {
    unsafe {
        ffi_guard(out_err, || {
            require_out_buf(out_json)?;
            let c = lookup_handle(client)?;
            let k = read_utf8(key, key_len, "key")?;
            let target = read_utf8(target_format, target_format_len, "target_format")?;
            let step = if step_len > 0 {
                Some(read_bytes(step_data, step_len, "step_data")?)
            } else {
                None
            };
            let src_key = if source_analysis_key_len > 0 {
                Some(read_utf8(source_analysis_key, source_analysis_key_len, "source_analysis_key")?)
            } else {
                None
            };
            let bytes = c.file_convert(k, target, step, src_key)?;
            write_buffer(out_json, bytes)
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hiram_submit_cam_verify(
    client: *mut hiram_client_t,
    key: *const c_char,
    key_len: usize,
    program_data: *const u8,
    program_len: usize,
    context_data: *const u8,
    context_len: usize,
    reference_data: *const u8,
    reference_len: usize,
    out_json: *mut hiram_buffer_t,
    out_err: *mut hiram_error_t,
) -> i32 {
    unsafe {
        ffi_guard(out_err, || {
            require_out_buf(out_json)?;
            let c = lookup_handle(client)?;
            let k = read_utf8(key, key_len, "key")?;
            let prog = read_bytes(program_data, program_len, "program_data")?;
            let ctx = read_bytes(context_data, context_len, "context_data")?;
            let ref_opt = if reference_len > 0 {
                Some(read_bytes(reference_data, reference_len, "reference_data")?)
            } else {
                None
            };
            let bytes = c.cam_verify(k, prog, ctx, ref_opt)?;
            write_buffer(out_json, bytes)
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hiram_submit_fdm_slice(
    client: *mut hiram_client_t,
    key: *const c_char,
    key_len: usize,
    project_data: *const u8,
    project_len: usize,
    plate: u8,
    plan_sha256: *const c_char,
    plan_sha256_len: usize,
    out_json: *mut hiram_buffer_t,
    out_err: *mut hiram_error_t,
) -> i32 {
    unsafe {
        ffi_guard(out_err, || {
            require_out_buf(out_json)?;
            let c = lookup_handle(client)?;
            let k = read_utf8(key, key_len, "key")?;
            let proj = read_bytes(project_data, project_len, "project_data")?;
            let plan = read_utf8(plan_sha256, plan_sha256_len, "plan_sha256")?;
            let bytes = c.fdm_slice(k, proj, plate, plan)?;
            write_buffer(out_json, bytes)
        })
    }
}

/// C ABI v1.1: submit independent FDM verification (`POST /v1/fdm/verify`).
/// `input_kind` must be `"gcode"` or `"package"`; `policy_json` is optional (`len == 0` -> omitted).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hiram_submit_fdm_verify(
    client: *mut hiram_client_t,
    key: *const c_char,
    key_len: usize,
    input_kind: *const c_char,
    input_kind_len: usize,
    input_data: *const u8,
    input_len: usize,
    policy_json: *const c_char,
    policy_json_len: usize,
    out_json: *mut hiram_buffer_t,
    out_err: *mut hiram_error_t,
) -> i32 {
    unsafe {
        ffi_guard(out_err, || {
            require_out_buf(out_json)?;
            let c = lookup_handle(client)?;
            let k = read_utf8(key, key_len, "key")?;
            let kind = read_utf8(input_kind, input_kind_len, "input_kind")?;
            let data = read_bytes(input_data, input_len, "input_data")?;
            let pol = if policy_json_len > 0 {
                Some(read_utf8(policy_json, policy_json_len, "policy_json")?)
            } else {
                None
            };
            let bytes = c.fdm_verify(k, kind, data, pol)?;
            write_buffer(out_json, bytes)
        })
    }
}

/// C ABI v1.3: submit independent FDM verify-fdm.v2 (`POST /v2/fdm/verify`).
/// `input_kind` must be `"gcode"`, `"package"`, or `"bgcode"`; `options_json` may be NULL/0.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hiram_submit_fdm_verify_v2(
    client: *mut hiram_client_t,
    key: *const c_char,
    key_len: usize,
    input_kind: *const c_char,
    input_kind_len: usize,
    input_data: *const u8,
    input_len: usize,
    options_json: *const c_char,
    options_json_len: usize,
    out_json: *mut hiram_buffer_t,
    out_err: *mut hiram_error_t,
) -> i32 {
    unsafe {
        ffi_guard(out_err, || {
            require_out_buf(out_json)?;
            let c = lookup_handle(client)?;
            let k = read_utf8(key, key_len, "key")?;
            let kind = read_utf8(input_kind, input_kind_len, "input_kind")?;
            let data = read_bytes(input_data, input_len, "input_data")?;
            let opts = if options_json_len > 0 {
                Some(read_utf8(options_json, options_json_len, "options_json")?)
            } else {
                None
            };
            let bytes = c.fdm_verify_v2(k, kind, data, opts)?;
            write_buffer(out_json, bytes)
        })
    }
}

/// C ABI v1.1: submit CAM verify.v2 (`POST /v2/cam/verify`).
/// `options_json` is an optional JSON object containing dialect/controllerPolicy/modelReference/meshBase64.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hiram_submit_cam_verify_v2(
    client: *mut hiram_client_t,
    key: *const c_char,
    key_len: usize,
    program_data: *const u8,
    program_len: usize,
    context_data: *const u8,
    context_len: usize,
    options_json: *const c_char,
    options_json_len: usize,
    out_json: *mut hiram_buffer_t,
    out_err: *mut hiram_error_t,
) -> i32 {
    unsafe {
        ffi_guard(out_err, || {
            require_out_buf(out_json)?;
            let c = lookup_handle(client)?;
            let k = read_utf8(key, key_len, "key")?;
            let prog = read_bytes(program_data, program_len, "program_data")?;
            let ctx = read_bytes(context_data, context_len, "context_data")?;
            let opts = if options_json_len > 0 {
                Some(read_utf8(options_json, options_json_len, "options_json")?)
            } else {
                None
            };
            let bytes = c.cam_verify_v2(k, prog, ctx, opts)?;
            write_buffer(out_json, bytes)
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hiram_lookup(
    client: *mut hiram_client_t,
    key: *const c_char,
    key_len: usize,
    out_json: *mut hiram_buffer_t,
    out_err: *mut hiram_error_t,
) -> i32 {
    unsafe {
        ffi_guard(out_err, || {
            require_out_buf(out_json)?;
            let c = lookup_handle(client)?;
            let k = read_utf8(key, key_len, "key")?;
            let bytes = c.lookup(k)?;
            write_buffer(out_json, bytes)
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hiram_cancel(
    client: *mut hiram_client_t,
    key: *const c_char,
    key_len: usize,
    out_json: *mut hiram_buffer_t,
    out_err: *mut hiram_error_t,
) -> i32 {
    unsafe {
        ffi_guard(out_err, || {
            require_out_buf(out_json)?;
            let c = lookup_handle(client)?;
            let k = read_utf8(key, key_len, "key")?;
            let bytes = c.cancel(k)?;
            write_buffer(out_json, bytes)
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hiram_read_receipt(
    client: *mut hiram_client_t,
    key: *const c_char,
    key_len: usize,
    expected_sha256: *const c_char,
    expected_sha256_len: usize,
    out_bytes: *mut hiram_buffer_t,
    out_err: *mut hiram_error_t,
) -> i32 {
    unsafe {
        ffi_guard(out_err, || {
            require_out_buf(out_bytes)?;
            let c = lookup_handle(client)?;
            let k = read_utf8(key, key_len, "key")?;
            let expected = if expected_sha256_len > 0 {
                Some(read_utf8(expected_sha256, expected_sha256_len, "expected_sha256")?)
            } else {
                None
            };
            let bytes = c.read_receipt(k, expected)?;
            write_buffer(out_bytes, bytes)
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hiram_read_role(
    client: *mut hiram_client_t,
    key: *const c_char,
    key_len: usize,
    role: *const c_char,
    role_len: usize,
    out_bytes: *mut hiram_buffer_t,
    out_err: *mut hiram_error_t,
) -> i32 {
    unsafe {
        ffi_guard(out_err, || {
            require_out_buf(out_bytes)?;
            let c = lookup_handle(client)?;
            let k = read_utf8(key, key_len, "key")?;
            let r = read_utf8(role, role_len, "role")?;
            let bytes = c.read_role(k, r)?;
            write_buffer(out_bytes, bytes)
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn hiram_ack(
    client: *mut hiram_client_t,
    key: *const c_char,
    key_len: usize,
    receipt_sha256: *const c_char,
    receipt_sha256_len: usize,
    out_json: *mut hiram_buffer_t,
    out_err: *mut hiram_error_t,
) -> i32 {
    unsafe {
        ffi_guard(out_err, || {
            require_out_buf(out_json)?;
            let c = lookup_handle(client)?;
            let k = read_utf8(key, key_len, "key")?;
            let rsha = read_utf8(receipt_sha256, receipt_sha256_len, "receipt_sha256")?;
            let bytes = c.ack(k, rsha)?;
            write_buffer(out_json, bytes)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handle_registry_rejects_null_bogus_and_double_release() {
        assert_eq!(hiram_abi_version_major(), 1);
        assert_eq!(hiram_abi_version_minor(), 3);
        assert_eq!(hiram_client_release(ptr::null_mut()), StatusCode::InvalidHandle as i32);
        let bogus = 0xdead_beefusize as *mut hiram_client_t;
        assert_eq!(hiram_client_release(bogus), StatusCode::InvalidHandle as i32);

        let mut client: *mut hiram_client_t = ptr::null_mut();
        let mut err = hiram_error_t {
            status: 0,
            http_status: 0,
            retryable: 0,
            _reserved: 0,
            code: ptr::null_mut(),
            message: ptr::null_mut(),
        };
        let url = b"http://127.0.0.1:8080";
        let tok = b"tok";
        let rc = unsafe {
            hiram_client_new_http(
                url.as_ptr().cast(),
                url.len(),
                tok.as_ptr().cast(),
                tok.len(),
                5000,
                &mut client,
                &mut err,
            )
        };
        assert_eq!(rc, StatusCode::Ok as i32);
        assert!(!client.is_null());

        // NULL output buffer rejected before network I/O
        let rc_null_out = unsafe { hiram_capabilities(client, ptr::null_mut(), &mut err) };
        assert_eq!(rc_null_out, StatusCode::InvalidArg as i32);
        unsafe { hiram_free_error(&mut err) };

        assert_eq!(hiram_client_release(client), StatusCode::Ok as i32);
        // Double release safely rejected!
        assert_eq!(hiram_client_release(client), StatusCode::InvalidHandle as i32);

        // Use after release safely rejected without UB!
        let mut buf = hiram_buffer_t { data: ptr::null_mut(), len: 0 };
        let rc2 = unsafe { hiram_capabilities(client, &mut buf, &mut err) };
        assert_eq!(rc2, StatusCode::InvalidHandle as i32);
        unsafe { hiram_free_error(&mut err) };
        unsafe { hiram_free_buffer(&mut buf) };
    }
}
