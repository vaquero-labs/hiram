//! Wave 2B `/v2/` HTTP dispatch (`WATCH` WebSocket sessions, `FLIGHT` Arrow IPC tickets &
//! streams, plus Wave 2A's `POST /v2/cam/verify`).
use crate::flight::{FlightService, FlightTicketRequest};
use crate::http::{HttpRequest, write_error, write_json};
use crate::service::{GatewayService, PrincipalPolicy, ServiceError};
use crate::ws::{WsReactor, WsReactorConfig};
use hiram_wire::{
    CAM_MAX_INPUT, CamVerifyV2Request, FdmVerifyV2Request, Labels, VERIFY_FDM_MAX_INPUT,
    base64_decode, object,
};
use std::io;
use std::net::TcpStream;
use std::sync::Arc;

/// Long-lived Wave 2B runtime state attached to the gateway HTTP server.
pub struct V2Runtime {
    pub ws: Arc<WsReactor>,
    pub flight: Arc<FlightService>,
}

impl V2Runtime {
    pub fn start(
        service: Arc<GatewayService>,
        ws_config: WsReactorConfig,
        flight: Arc<FlightService>,
    ) -> io::Result<Arc<Self>> {
        let ws = Arc::new(WsReactor::start(service, ws_config)?);
        Ok(Arc::new(Self { ws, flight }))
    }

    pub fn shutdown(&self) {
        self.ws.shutdown();
    }
}

fn parse_strict_json<T: serde::de::DeserializeOwned>(body: &[u8]) -> Result<T, ServiceError> {
    if !object(body, true) {
        return Err(ServiceError::new(
            400,
            "bad_request",
            "expected strict JSON object without duplicate keys",
            false,
        ));
    }
    serde_json::from_slice(body)
        .map_err(|e| ServiceError::new(400, "bad_request", format!("invalid JSON: {e}"), false))
}

/// Dispatch every `/v2/*` request cleanly off `http.rs`'s Wave 2A seam.
pub fn handle_v2_route(
    mut stream: TcpStream,
    req: HttpRequest,
    service: &GatewayService,
    v2: &V2Runtime,
) {
    // 1. `/v2/ws/session` authenticates via Zoo-compatible first-frame `headers` auth inside
    //    `WsReactor` (not HTTP `Authorization` header), consuming `Upgrade` `leftover_bytes`.
    if req.method == "GET" && req.path == "/v2/ws/session" {
        if let Err((mut stream, err)) =
            v2.ws.upgrade_and_admit(stream, &req.headers, req.leftover_bytes)
        {
            write_error(&mut stream, &err);
        }
        return;
    }

    // 2. All other `/v2/*` HTTP routes require Bearer authentication.
    let principal: PrincipalPolicy = match service.authenticate(req.header("authorization")) {
        Ok(p) => p,
        Err(e) => {
            write_error(&mut stream, &e);
            return;
        }
    };

    // 3. `POST /v2/cam/verify` (Wave 2A).
    if req.method == "POST" && req.path == "/v2/cam/verify" {
        let key = req.header("idempotency-key");
        let res = parse_strict_json::<CamVerifyV2Request>(&req.body).and_then(|r| {
            let prog = base64_decode(&r.program_base64, CAM_MAX_INPUT)
                .map_err(|e| ServiceError::new(400, e, "invalid programBase64", false))?;
            let ctx = base64_decode(&r.context_base64, CAM_MAX_INPUT)
                .map_err(|e| ServiceError::new(400, e, "invalid contextBase64", false))?;
            let mesh = match r.mesh_base64 {
                Some(ref b64) => Some(
                    base64_decode(b64, CAM_MAX_INPUT)
                        .map_err(|e| ServiceError::new(400, e, "invalid meshBase64", false))?,
                ),
                None => None,
            };
            let face_map = match r.face_map_base64 {
                Some(ref b64) => Some(
                    base64_decode(b64, 16 << 20)
                        .map_err(|e| ServiceError::new(400, e, "invalid faceMapBase64", false))?,
                ),
                None => None,
            };
            let reference = match r.reference_base64 {
                Some(ref b64) => Some(
                    base64_decode(b64, CAM_MAX_INPUT)
                        .map_err(|e| ServiceError::new(400, e, "invalid referenceBase64", false))?,
                ),
                None => None,
            };
            let labels = Labels { tags: r.tags, metadata: r.metadata };
            service.submit_cam_verify_v2(
                &principal,
                key,
                prog,
                ctx,
                r.controller_dialect.as_deref(),
                r.controller_policy,
                mesh,
                face_map,
                r.model_reference,
                r.dexel_pitch_mm,
                reference,
                r.pins,
                labels,
            )
        });
        match res {
            Ok(out) => {
                let loc = out.operation.links.self_href.clone();
                write_json(&mut stream, out.http_status, &[("Location", &loc)], &out.operation);
            }
            Err(e) => write_error(&mut stream, &e),
        }
        return;
    }

    // 3b. `POST /v2/fdm/verify` (verify-fdm.v2: physics + GPU Split-Trust + bgcode).
    if req.method == "POST" && req.path == "/v2/fdm/verify" {
        let key = req.header("idempotency-key");
        let res = parse_strict_json::<FdmVerifyV2Request>(&req.body).and_then(|r| {
            let gcode = match r.gcode_base64 {
                Some(ref b64) => Some(
                    base64_decode(b64, VERIFY_FDM_MAX_INPUT)
                        .map_err(|e| ServiceError::new(400, e, "invalid gcodeBase64", false))?,
                ),
                None => None,
            };
            let pkg = match r.package_base64 {
                Some(ref b64) => Some(
                    base64_decode(b64, VERIFY_FDM_MAX_INPUT)
                        .map_err(|e| ServiceError::new(400, e, "invalid packageBase64", false))?,
                ),
                None => None,
            };
            let bgcode = match r.bgcode_base64 {
                Some(ref b64) => Some(
                    base64_decode(b64, VERIFY_FDM_MAX_INPUT)
                        .map_err(|e| ServiceError::new(400, e, "invalid bgcodeBase64", false))?,
                ),
                None => None,
            };
            let reference = match r.reference_base64 {
                Some(ref b64) => Some(
                    base64_decode(b64, VERIFY_FDM_MAX_INPUT)
                        .map_err(|e| ServiceError::new(400, e, "invalid referenceBase64", false))?,
                ),
                None => None,
            };
            let labels = Labels { tags: r.tags, metadata: r.metadata };
            service.submit_fdm_verify_v2(
                &principal,
                key,
                gcode,
                pkg,
                bgcode,
                r.cad_spec,
                reference,
                r.policy,
                r.dialect.as_deref(),
                r.machine_profile.as_deref(),
                r.strict_flow,
                r.treat_thermal_warnings_as_fail,
                r.slice_receipt_sha256.as_deref(),
                r.expected_gcode_sha256.as_deref(),
                r.expected_effective_settings_sha256.as_deref(),
                r.pins,
                labels,
            )
        });
        match res {
            Ok(out) => {
                let loc = out.operation.links.self_href.clone();
                write_json(&mut stream, out.http_status, &[("Location", &loc)], &out.operation);
            }
            Err(e) => write_error(&mut stream, &e),
        }
        return;
    }

    // 4. `POST /v2/async/operations/{key}/flight/ticket` (Wave 2B Flight ticket issuance).
    if req.method == "POST"
        && let Some(rest) = req.path.strip_prefix("/v2/async/operations/")
    {
        let segs: Vec<&str> = rest.split('/').collect();
        if let [key, "flight", "ticket"] = segs.as_slice() {
            let res = parse_strict_json::<FlightTicketRequest>(&req.body)
                .and_then(|r| v2.flight.issue_ticket(service, &principal, key, r));
            match res {
                Ok(resp) => write_json(&mut stream, 200, &[], &resp),
                Err(e) => write_error(&mut stream, &e),
            }
            return;
        }
    }

    // 5. `GET /v2/flight/tickets/{ticket}` (Wave 2B Flight Arrow IPC chunked stream).
    if req.method == "GET"
        && let Some(ticket) = req.path.strip_prefix("/v2/flight/tickets/")
        && !ticket.is_empty()
        && !ticket.contains('/')
    {
        if let Err(e) = v2.flight.stream_ticket(&mut stream, service, &principal, ticket) {
            write_error(&mut stream, &e);
        }
        return;
    }

    let err = ServiceError::new(
        404,
        "not_found",
        format!("no route for {} {}", req.method, req.path),
        false,
    );
    write_error(&mut stream, &err);
}
