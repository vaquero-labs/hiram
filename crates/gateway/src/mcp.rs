//! Scoped stdio JSON-RPC 2.0 MCP adapter (`hiram mcp serve`, `MCP`, FR-API-3).
//!
//! - Keeps stdout strictly clean for newline-delimited JSON-RPC frames.
//! - Dynamically discovers tools strictly from the caller's authorized `GET /v1/capabilities`.
//! - Validates local file handles strictly inside `--allow-root` (never permits arbitrary path reads/writes).
//! - Exposes NO machine-control tools and NO implicit ACK.
//! - Clean client disconnect/EOF preserves all durable operations intact.
use crate::client::GatewayClient;
use crate::schema::API_VERSION;
use hiram_wire::base64_decode;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fs;
use std::io::{BufRead, Write};
use std::path::PathBuf;
use std::time::Duration;

pub const MCP_PROTOCOL_VERSION: &str = "2025-11-25";

pub struct McpServer {
    client: GatewayClient,
    allow_root: Option<PathBuf>,
}

impl McpServer {
    pub fn new(client: GatewayClient, allow_root: Option<PathBuf>) -> Result<Self, String> {
        let canonical_root = match allow_root {
            Some(p) => Some(
                fs::canonicalize(&p)
                    .map_err(|e| format!("--allow-root {} cannot be resolved: {e}", p.display()))?,
            ),
            None => None,
        };
        Ok(Self { client, allow_root: canonical_root })
    }

    pub fn serve_stdio(&self, mut input: impl BufRead, mut output: impl Write) -> std::io::Result<()> {
        let mut line = String::new();
        loop {
            line.clear();
            let n = input.read_line(&mut line)?;
            if n == 0 {
                // Clean disconnect: NEVER cancel or ACK durable operations!
                break;
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(reply) = self.handle_raw_line(trimmed) {
                let encoded = serde_json::to_string(&reply).unwrap_or_else(|_| "{}".into());
                writeln!(output, "{encoded}")?;
                output.flush()?;
            }
        }
        Ok(())
    }

    pub fn handle_raw_line(&self, line: &str) -> Option<Value> {
        let req: Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(e) => {
                return Some(json_rpc_error(Value::Null, -32700, &format!("parse error: {e}")));
            }
        };
        if req["jsonrpc"] != "2.0" {
            return Some(json_rpc_error(
                req.get("id").cloned().unwrap_or(Value::Null),
                -32600,
                "invalid jsonrpc version",
            ));
        }
        let id = req.get("id").cloned();
        let method = req["method"].as_str().unwrap_or("");
        let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

        // JSON-RPC notifications have no `id` and must NOT produce a response.
        let Some(id) = id else {
            return None;
        };

        let response = match method {
            "initialize" => {
                let requested = params["protocolVersion"].as_str().unwrap_or(MCP_PROTOCOL_VERSION);
                json_rpc_result(
                    id,
                    json!({
                        "protocolVersion": requested,
                        "capabilities": {
                            "tools": { "listChanged": false }
                        },
                        "serverInfo": {
                            "name": "hiram-mcp",
                            "version": API_VERSION
                        }
                    }),
                )
            }
            "ping" => json_rpc_result(id, json!({})),
            "tools/list" => match self.list_authorized_tools() {
                Ok(tools) => json_rpc_result(id, json!({ "tools": tools })),
                Err(msg) => json_rpc_error(id, -32000, &msg),
            },
            "tools/call" => {
                let name = params["name"].as_str().unwrap_or("");
                let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
                match self.call_tool(name, &args) {
                    Ok(result) => {
                        let text = serde_json::to_string_pretty(&result).unwrap_or_default();
                        json_rpc_result(
                            id,
                            json!({
                                "content": [{ "type": "text", "text": text }],
                                "structuredContent": result,
                                "isError": false
                            }),
                        )
                    }
                    Err(msg) => json_rpc_result(
                        id,
                        json!({
                            "content": [{ "type": "text", "text": msg }],
                            "isError": true
                        }),
                    ),
                }
            }
            _ => json_rpc_error(id, -32601, &format!("method not found: {method}")),
        };
        Some(response)
    }

    fn authorized_tool_names(&self) -> Result<BTreeSet<String>, String> {
        let caps = self.client.capabilities()?;
        let mut names = BTreeSet::new();
        for op in &caps.operations {
            let tool = match op.id.as_str() {
                "capabilities.get" => Some("hiram_capabilities"),
                "file.analyze" if op.ready => Some("hiram_file_analyze"),
                "file.volume" if op.ready => Some("hiram_file_volume"),
                "file.surface_area" if op.ready => Some("hiram_file_surface_area"),
                "file.mass" if op.ready => Some("hiram_file_mass"),
                "file.center_of_mass" if op.ready => Some("hiram_file_center_of_mass"),
                "file.convert" if op.ready => Some("hiram_file_convert"),
                "cam.verify" if op.ready => Some("hiram_cam_verify"),
                "fdm.slice" if op.ready => Some("hiram_fdm_slice"),
                "fdm.verify" if op.ready => Some("hiram_fdm_verify"),
                "fdm.verify.v2" if op.ready => Some("hiram_fdm_verify_v2"),
                "operations.lookup" => Some("hiram_operation_lookup"),
                "operations.receipt" => Some("hiram_operation_receipt"),
                "operations.cancel" => Some("hiram_operation_cancel"),
                _ => None,
            };
            if let Some(t) = tool {
                names.insert(t.to_string());
            }
        }
        Ok(names)
    }

    fn list_authorized_tools(&self) -> Result<Vec<Value>, String> {
        let allowed = self.authorized_tool_names()?;
        let catalog_tools = [
            (
                "hiram_capabilities",
                "Discover caller-authorized Hiram operations, worker readiness, limits, and format pairs.",
                json!({ "type": "object", "additionalProperties": false, "properties": {} }),
            ),
            (
                "hiram_file_analyze",
                "Analyze a closed STEP solid and return operation metadata, metrics, and receipt digest.",
                json!({
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["key"],
                    "properties": {
                        "key": { "type": "string" },
                        "handle": { "type": "string", "description": "Relative file handle within allow-root" },
                        "stepBase64": { "type": "string" },
                        "wait": { "type": "boolean", "default": true }
                    }
                }),
            ),
            (
                "hiram_file_volume",
                "Compute receipt-backed B-Rep solid volume (mm3) for a closed STEP model.",
                json!({
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["key"],
                    "properties": {
                        "key": { "type": "string" },
                        "handle": { "type": "string" },
                        "stepBase64": { "type": "string" },
                        "wait": { "type": "boolean", "default": true }
                    }
                }),
            ),
            (
                "hiram_file_surface_area",
                "Compute receipt-backed B-Rep surface area (mm2) for a closed STEP model.",
                json!({
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["key"],
                    "properties": {
                        "key": { "type": "string" },
                        "handle": { "type": "string" },
                        "stepBase64": { "type": "string" },
                        "wait": { "type": "boolean", "default": true }
                    }
                }),
            ),
            (
                "hiram_file_mass",
                "Compute density-weighted mass (g) for a closed STEP solid via analyze.v2. Fails closed on missing/nonpositive density or open shells.",
                json!({
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["key", "densitySpec"],
                    "properties": {
                        "key": { "type": "string" },
                        "handle": { "type": "string", "description": "Relative file handle within allow-root" },
                        "stepBase64": { "type": "string" },
                        "densitySpec": { "type": "object" },
                        "wait": { "type": "boolean", "default": true }
                    }
                }),
            ),
            (
                "hiram_file_center_of_mass",
                "Compute density-weighted center of mass (mm) for a closed STEP solid via analyze.v2 with explicit frame and weighting.",
                json!({
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["key", "densitySpec"],
                    "properties": {
                        "key": { "type": "string" },
                        "handle": { "type": "string", "description": "Relative file handle within allow-root" },
                        "stepBase64": { "type": "string" },
                        "densitySpec": { "type": "object" },
                        "wait": { "type": "boolean", "default": true }
                    }
                }),
            ),
            (
                "hiram_file_convert",
                "Export a STEP model to a traceable GLB preview or certified binary STL (or reuse an existing analysis key). Never writes arbitrary paths.",
                json!({
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["key", "targetFormat"],
                    "properties": {
                        "key": { "type": "string" },
                        "targetFormat": { "type": "string", "enum": ["glb", "stl"] },
                        "policy": { "type": "string", "enum": ["preview-v1", "certified-mesh-v1"] },
                        "handle": { "type": "string" },
                        "stepBase64": { "type": "string" },
                        "sourceAnalysisKey": { "type": "string" },
                        "wait": { "type": "boolean", "default": true }
                    }
                }),
            ),
            (
                "hiram_cam_verify",
                "Independently verify an external 3-axis NC program against a pinned setup context. Never authorizes machining.",
                json!({
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["key"],
                    "properties": {
                        "key": { "type": "string" },
                        "programHandle": { "type": "string" },
                        "contextHandle": { "type": "string" },
                        "referenceHandle": { "type": "string" },
                        "programBase64": { "type": "string" },
                        "contextBase64": { "type": "string" },
                        "referenceBase64": { "type": "string" },
                        "wait": { "type": "boolean", "default": true }
                    }
                }),
            ),
            (
                "hiram_fdm_slice",
                "Slice an approved 3MF plate using the pinned Orca profile.",
                json!({
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["key", "planSha256"],
                    "properties": {
                        "key": { "type": "string" },
                        "handle": { "type": "string" },
                        "projectBase64": { "type": "string" },
                        "plate": { "type": "integer", "const": 1 },
                        "planSha256": { "type": "string" },
                        "wait": { "type": "boolean", "default": true }
                    }
                }),
            ),
            (
                "hiram_fdm_verify",
                "Independently verify FDM G-code or a .gcode.3mf package without trusting slicer statistics. Never authorizes unattended production.",
                json!({
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["key"],
                    "properties": {
                        "key": { "type": "string" },
                        "gcodeHandle": { "type": "string" },
                        "gcodeBase64": { "type": "string" },
                        "packageHandle": { "type": "string" },
                        "packageBase64": { "type": "string" },
                        "referenceHandle": { "type": "string" },
                        "referenceBase64": { "type": "string" },
                        "policy": { "type": "object" },
                        "dialect": { "type": "string", "enum": ["marlin", "klipper"] },
                        "sliceReceiptSha256": { "type": "string" },
                        "expectedGcodeSha256": { "type": "string" },
                        "expectedEffectiveSettingsSha256": { "type": "string" },
                        "wait": { "type": "boolean", "default": true }
                    }
                }),
            ),
            (
                "hiram_fdm_verify_v2",
                "Independently verify FDM G-code, .gcode.3mf, or .bgcode with deterministic physics and GPU Split-Trust nozzle-cone screening. Never authorizes unattended production.",
                json!({
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["key"],
                    "properties": {
                        "key": { "type": "string" },
                        "gcodeHandle": { "type": "string" },
                        "gcodeBase64": { "type": "string" },
                        "packageHandle": { "type": "string" },
                        "packageBase64": { "type": "string" },
                        "bgcodeHandle": { "type": "string" },
                        "bgcodeBase64": { "type": "string" },
                        "cadSpec": { "type": "object" },
                        "referenceHandle": { "type": "string" },
                        "referenceBase64": { "type": "string" },
                        "policy": { "type": "object" },
                        "dialect": { "type": "string", "enum": ["marlin", "klipper"] },
                        "machineProfile": {
                            "type": "string",
                            "enum": ["bambu_a1_mini", "bambu_p1s", "voron_24_klipper", "prusa_mk4", "elegoo_cc2_cosmos"]
                        },
                        "strictFlow": { "type": "boolean" },
                        "treatThermalWarningsAsFail": { "type": "boolean" },
                        "sliceReceiptSha256": { "type": "string" },
                        "expectedGcodeSha256": { "type": "string" },
                        "expectedEffectiveSettingsSha256": { "type": "string" },
                        "wait": { "type": "boolean", "default": true }
                    }
                }),
            ),
            (
                "hiram_operation_lookup",
                "Authoritative lookup of a caller-scoped durable operation on its original authority.",
                json!({
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["key"],
                    "properties": { "key": { "type": "string" } }
                }),
            ),
            (
                "hiram_operation_receipt",
                "Fetch and verify the immutable receipt for a completed caller-scoped operation.",
                json!({
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["key"],
                    "properties": { "key": { "type": "string" } }
                }),
            ),
            (
                "hiram_operation_cancel",
                "Cancel a caller-scoped operation on its original authority.",
                json!({
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["key"],
                    "properties": { "key": { "type": "string" } }
                }),
            ),
        ];

        Ok(catalog_tools
            .into_iter()
            .filter(|(name, _, _)| allowed.contains(*name))
            .map(|(name, desc, schema)| {
                json!({
                    "name": name,
                    "description": desc,
                    "inputSchema": schema
                })
            })
            .collect())
    }

    fn read_scoped_handle(&self, handle: &str, max_bytes: usize) -> Result<Vec<u8>, String> {
        use std::ffi::CString;
        use std::io::Read;
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        use std::os::unix::ffi::OsStrExt;
        use std::path::{Component, Path};

        let Some(root) = &self.allow_root else {
            return Err(
                "file handles are disabled (start `hiram mcp serve --allow-root <DIR>`)".into(),
            );
        };
        if handle.is_empty()
            || handle.contains('\\')
            || handle.contains('\0')
            || handle.chars().any(char::is_control)
        {
            return Err(format!("rejected unscoped or unsafe handle `{handle}`"));
        }
        let mut components: Vec<CString> = Vec::new();
        for comp in Path::new(handle).components() {
            match comp {
                Component::Normal(seg) => {
                    let cs = CString::new(seg.as_bytes())
                        .map_err(|_| format!("rejected invalid handle `{handle}`"))?;
                    components.push(cs);
                }
                _ => {
                    return Err(format!("rejected unscoped or traversal handle `{handle}`"));
                }
            }
        }
        if components.is_empty() || components.len() > 32 {
            return Err(format!("rejected handle depth `{handle}`"));
        }

        let root_cstr = CString::new(root.as_os_str().as_bytes())
            .map_err(|_| "invalid allow-root path".to_string())?;
        // SAFETY: valid NUL-terminated path; returned fd is immediately owned by OwnedFd.
        let root_raw = unsafe {
            libc::open(
                root_cstr.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if root_raw < 0 {
            return Err(format!("allow-root unavailable: {}", std::io::Error::last_os_error()));
        }
        // SAFETY: root_raw >= 0 is a freshly opened unique fd.
        let mut dir_fd = unsafe { OwnedFd::from_raw_fd(root_raw) };

        let last_idx = components.len() - 1;
        for seg in &components[..last_idx] {
            // SAFETY: dir_fd is a live directory fd, seg is NUL-terminated, O_NOFOLLOW forbids symlinks.
            let next_raw = unsafe {
                libc::openat(
                    dir_fd.as_raw_fd(),
                    seg.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if next_raw < 0 {
                return Err(format!(
                    "handle `{handle}` rejected (symlink or missing directory)"
                ));
            }
            // SAFETY: next_raw >= 0 is a freshly opened unique fd.
            dir_fd = unsafe { OwnedFd::from_raw_fd(next_raw) };
        }

        // SAFETY: dir_fd is a live directory fd, final component opened with O_NOFOLLOW | O_NONBLOCK.
        let file_raw = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                components[last_idx].as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
            )
        };
        if file_raw < 0 {
            return Err(format!(
                "handle `{handle}` rejected (symlink, missing, or unreadable)"
            ));
        }
        // SAFETY: file_raw >= 0 is a freshly opened unique fd transferred exclusively to File.
        let file = unsafe { fs::File::from_raw_fd(file_raw) };
        let meta = file.metadata().map_err(|e| format!("fstat failed: {e}"))?;
        if !meta.is_file() || meta.len() == 0 || meta.len() as usize > max_bytes {
            return Err(format!("handle `{handle}` size or type out of bounds"));
        }
        let mut buf = Vec::with_capacity(meta.len() as usize);
        file.take(max_bytes as u64 + 1)
            .read_to_end(&mut buf)
            .map_err(|e| format!("read failed: {e}"))?;
        if buf.is_empty() || buf.len() > max_bytes {
            return Err(format!("handle `{handle}` size out of bounds"));
        }
        Ok(buf)
    }

    fn resolve_bytes(
        &self,
        args: &Value,
        handle_key: &str,
        b64_key: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, String> {
        if let Some(h) = args.get(handle_key).and_then(Value::as_str) {
            self.read_scoped_handle(h, max_bytes)
        } else if let Some(b64) = args.get(b64_key).and_then(Value::as_str) {
            base64_decode(b64, max_bytes).map_err(|e| format!("invalid {b64_key}: {e}"))
        } else {
            Err(format!("missing `{handle_key}` or `{b64_key}`"))
        }
    }

    fn call_tool(&self, name: &str, args: &Value) -> Result<Value, String> {
        let allowed = self.authorized_tool_names()?;
        if !allowed.contains(name) {
            return Err(format!("tool `{name}` is not enabled or authorized for this caller"));
        }
        let wait = args.get("wait").and_then(Value::as_bool).unwrap_or(true);
        let finish = |op: hiram_wire::AsyncOperationResponse| -> Result<Value, String> {
            let final_op = if wait
                && !matches!(op.status.as_str(), "succeeded" | "failed" | "cancelled")
            {
                self.client.wait_terminal(&op.key, Duration::from_secs(30))?
            } else {
                op
            };
            serde_json::to_value(final_op).map_err(|e| e.to_string())
        };

        match name {
            "hiram_capabilities" => {
                let caps = self.client.capabilities()?;
                serde_json::to_value(caps).map_err(|e| e.to_string())
            }
            "hiram_file_analyze" => {
                let key = args["key"].as_str().ok_or("missing `key`")?;
                let bytes = self.resolve_bytes(args, "handle", "stepBase64", hiram_wire::CAM_MAX_INPUT)?;
                finish(self.client.file_analyze(key, &bytes)?)
            }
            "hiram_file_volume" => {
                let key = args["key"].as_str().ok_or("missing `key`")?;
                let bytes = self.resolve_bytes(args, "handle", "stepBase64", hiram_wire::CAM_MAX_INPUT)?;
                finish(self.client.file_volume(key, &bytes)?)
            }
            "hiram_file_surface_area" => {
                let key = args["key"].as_str().ok_or("missing `key`")?;
                let bytes = self.resolve_bytes(args, "handle", "stepBase64", hiram_wire::CAM_MAX_INPUT)?;
                finish(self.client.file_surface_area(key, &bytes)?)
            }
            "hiram_file_mass" => {
                let key = args["key"].as_str().ok_or("missing `key`")?;
                let density_spec = args.get("densitySpec").ok_or("missing `densitySpec`")?;
                let bytes = self.resolve_bytes(args, "handle", "stepBase64", hiram_wire::CAM_MAX_INPUT)?;
                finish(self.client.file_mass(key, &bytes, density_spec)?)
            }
            "hiram_file_center_of_mass" => {
                let key = args["key"].as_str().ok_or("missing `key`")?;
                let density_spec = args.get("densitySpec").ok_or("missing `densitySpec`")?;
                let bytes = self.resolve_bytes(args, "handle", "stepBase64", hiram_wire::CAM_MAX_INPUT)?;
                finish(self.client.file_center_of_mass(key, &bytes, density_spec)?)
            }
            "hiram_file_convert" => {
                let key = args["key"].as_str().ok_or("missing `key`")?;
                let target = args["targetFormat"].as_str().unwrap_or("glb");
                let default_policy = if target == "stl" { "certified-mesh-v1" } else { "preview-v1" };
                let policy = args.get("policy").and_then(Value::as_str).unwrap_or(default_policy);
                if let Some(src_key) = args.get("sourceAnalysisKey").and_then(Value::as_str) {
                    finish(self.client.file_convert_with_policy(key, target, policy, None, Some(src_key))?)
                } else {
                    let bytes =
                        self.resolve_bytes(args, "handle", "stepBase64", hiram_wire::CAM_MAX_INPUT)?;
                    finish(self.client.file_convert_with_policy(key, target, policy, Some(&bytes), None)?)
                }
            }
            "hiram_cam_verify" => {
                let key = args["key"].as_str().ok_or("missing `key`")?;
                let prog = self.resolve_bytes(
                    args,
                    "programHandle",
                    "programBase64",
                    hiram_wire::CAM_MAX_INPUT,
                )?;
                let ctx = self.resolve_bytes(
                    args,
                    "contextHandle",
                    "contextBase64",
                    hiram_wire::CAM_MAX_INPUT,
                )?;
                let ref_b = if args.get("referenceHandle").is_some()
                    || args.get("referenceBase64").is_some()
                {
                    Some(self.resolve_bytes(
                        args,
                        "referenceHandle",
                        "referenceBase64",
                        hiram_wire::CAM_MAX_INPUT,
                    )?)
                } else {
                    None
                };
                finish(self.client.cam_verify(key, &prog, &ctx, ref_b.as_deref())?)
            }
            "hiram_fdm_slice" => {
                let key = args["key"].as_str().ok_or("missing `key`")?;
                let plan = args["planSha256"].as_str().ok_or("missing `planSha256`")?;
                let plate = args.get("plate").and_then(Value::as_u64).unwrap_or(1) as u8;
                let bytes = self.resolve_bytes(
                    args,
                    "handle",
                    "projectBase64",
                    hiram_wire::SLICE_MAX_INPUT,
                )?;
                finish(self.client.fdm_slice(key, &bytes, plate, plan)?)
            }
            "hiram_fdm_verify" => {
                let key = args["key"].as_str().ok_or("missing `key`")?;
                let has_gcode = args.get("gcodeHandle").is_some() || args.get("gcodeBase64").is_some();
                let has_pkg = args.get("packageHandle").is_some() || args.get("packageBase64").is_some();
                let gcode = if has_gcode {
                    Some(self.resolve_bytes(
                        args,
                        "gcodeHandle",
                        "gcodeBase64",
                        hiram_wire::VERIFY_FDM_MAX_INPUT,
                    )?)
                } else {
                    None
                };
                let package = if has_pkg {
                    Some(self.resolve_bytes(
                        args,
                        "packageHandle",
                        "packageBase64",
                        hiram_wire::VERIFY_FDM_MAX_INPUT,
                    )?)
                } else {
                    None
                };
                let reference = if args.get("referenceHandle").is_some()
                    || args.get("referenceBase64").is_some()
                {
                    Some(self.resolve_bytes(
                        args,
                        "referenceHandle",
                        "referenceBase64",
                        hiram_wire::VERIFY_FDM_MAX_INPUT,
                    )?)
                } else {
                    None
                };
                let policy = args.get("policy");
                let dialect = args.get("dialect").and_then(Value::as_str);
                let slice_rcpt = args.get("sliceReceiptSha256").and_then(Value::as_str);
                let exp_gcode = args.get("expectedGcodeSha256").and_then(Value::as_str);
                let exp_settings = args
                    .get("expectedEffectiveSettingsSha256")
                    .and_then(Value::as_str);
                finish(self.client.fdm_verify(
                    key,
                    gcode.as_deref(),
                    package.as_deref(),
                    reference.as_deref(),
                    policy,
                    dialect,
                    slice_rcpt,
                    exp_gcode,
                    exp_settings,
                )?)
            }
            "hiram_fdm_verify_v2" => {
                let key = args["key"].as_str().ok_or("missing `key`")?;
                let gcode = if args.get("gcodeHandle").is_some() || args.get("gcodeBase64").is_some() {
                    Some(self.resolve_bytes(
                        args,
                        "gcodeHandle",
                        "gcodeBase64",
                        hiram_wire::VERIFY_FDM_MAX_INPUT,
                    )?)
                } else {
                    None
                };
                let package = if args.get("packageHandle").is_some() || args.get("packageBase64").is_some() {
                    Some(self.resolve_bytes(
                        args,
                        "packageHandle",
                        "packageBase64",
                        hiram_wire::VERIFY_FDM_MAX_INPUT,
                    )?)
                } else {
                    None
                };
                let bgcode = if args.get("bgcodeHandle").is_some() || args.get("bgcodeBase64").is_some() {
                    Some(self.resolve_bytes(
                        args,
                        "bgcodeHandle",
                        "bgcodeBase64",
                        hiram_wire::VERIFY_FDM_MAX_INPUT,
                    )?)
                } else {
                    None
                };
                let reference = if args.get("referenceHandle").is_some()
                    || args.get("referenceBase64").is_some()
                {
                    Some(self.resolve_bytes(
                        args,
                        "referenceHandle",
                        "referenceBase64",
                        hiram_wire::VERIFY_FDM_MAX_INPUT,
                    )?)
                } else {
                    None
                };
                let cad_spec = args.get("cadSpec");
                let policy = args.get("policy");
                let dialect = args.get("dialect").and_then(Value::as_str);
                let machine_profile = args.get("machineProfile").and_then(Value::as_str);
                let strict_flow = args.get("strictFlow").and_then(Value::as_bool);
                let treat_thermal = args
                    .get("treatThermalWarningsAsFail")
                    .and_then(Value::as_bool);
                let slice_rcpt = args.get("sliceReceiptSha256").and_then(Value::as_str);
                let exp_gcode = args.get("expectedGcodeSha256").and_then(Value::as_str);
                let exp_settings = args
                    .get("expectedEffectiveSettingsSha256")
                    .and_then(Value::as_str);
                finish(self.client.fdm_verify_v2(
                    key,
                    gcode.as_deref(),
                    package.as_deref(),
                    bgcode.as_deref(),
                    cad_spec,
                    reference.as_deref(),
                    policy,
                    dialect,
                    machine_profile,
                    strict_flow,
                    treat_thermal,
                    slice_rcpt,
                    exp_gcode,
                    exp_settings,
                )?)
            }
            "hiram_operation_lookup" => {
                let key = args["key"].as_str().ok_or("missing `key`")?;
                serde_json::to_value(self.client.lookup(key)?).map_err(|e| e.to_string())
            }
            "hiram_operation_receipt" => {
                let key = args["key"].as_str().ok_or("missing `key`")?;
                let raw = self.client.get_receipt(key, None)?;
                let parsed: Value = serde_json::from_slice(&raw)
                    .map_err(|e| format!("invalid receipt JSON: {e}"))?;
                Ok(json!({
                    "key": key,
                    "receiptSha256": hiram_wire::sha256_hex(&raw),
                    "receipt": parsed
                }))
            }
            "hiram_operation_cancel" => {
                let key = args["key"].as_str().ok_or("missing `key`")?;
                serde_json::to_value(self.client.cancel(key)?).map_err(|e| e.to_string())
            }
            _ => Err(format!("unknown tool `{name}`")),
        }
    }
}

fn json_rpc_result(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    })
}

fn json_rpc_error(id: Value, code: i32, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message
        }
    })
}
