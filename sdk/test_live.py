"""Exercise all 4 generated SDKs, CLI, MCP, REST, and direct UDS against live workers on isolated loopback."""
from contextlib import ExitStack, contextmanager
import http.server
import io
import json
import math
import os
from pathlib import Path
import secrets
import select
import socket
import struct
import subprocess as sp
import sys
import tempfile
import threading
import time
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "sdk/python"))
from hiram_sdk import HiramApiError, HiramClient, sha256_hex


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def resolve_binary():
    if len(sys.argv) > 1:
        return Path(sys.argv[1]).resolve()
    candidates = []
    if os.environ.get("HIRAM_BIN"):
        candidates.append(Path(os.environ["HIRAM_BIN"]))
    if os.environ.get("CARGO_TARGET_DIR"):
        tdir = Path(os.environ["CARGO_TARGET_DIR"])
        candidates.extend([tdir / "debug/hiram", tdir / "release/hiram"])
    candidates.extend([ROOT / "target/debug/hiram", ROOT / "target/release/hiram"])
    try:
        common = sp.check_output(
            ["git", "rev-parse", "--git-common-dir"], cwd=ROOT, timeout=10
        ).decode("utf-8").strip()
        common_path = Path(common) if os.path.isabs(common) else (ROOT / common)
        main_root = common_path.resolve().parent
        candidates.extend([main_root / "target/debug/hiram", main_root / "target/release/hiram"])
    except Exception:
        pass
    for path in candidates:
        if path.is_file():
            return path.resolve()
    raise RuntimeError(
        "Cannot locate `hiram` binary; build with `cargo build --frozen -p hiram` or pass path as argv[1]"
    )


def _drain_stream(stream):
    try:
        while stream.readline():
            pass
    except Exception:
        pass
    finally:
        try:
            stream.close()
        except Exception:
            pass


@contextmanager
def server(command, env):
    proc = sp.Popen(command, env=env, stdin=sp.DEVNULL, stdout=sp.DEVNULL, stderr=sp.PIPE)
    drainer = None
    try:
        check(select.select([proc.stderr], [], [], 30)[0], f"No startup record from {command}")
        line = proc.stderr.readline()
        check(line.startswith(b"{"), f"Startup failed for {command}: {line!r}")
        drainer = threading.Thread(target=_drain_stream, args=(proc.stderr,), daemon=True)
        drainer.start()
        yield json.loads(line)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except sp.TimeoutExpired:
            proc.kill()
            proc.wait()
        if drainer is not None:
            drainer.join(timeout=2)
        else:
            proc.stderr.close()


def uds_call(sock_path, authority, op, body, payload=b""):
    req_id = "py-uds-" + secrets.token_hex(4)
    hdr = json.dumps(
        {"v": 1, "id": req_id, "authority": authority, "op": op, "body": body}
    ).encode("utf-8")
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(30.0)
    try:
        sock.connect(str(sock_path))
        sock.sendall(struct.pack(">I", len(hdr)) + hdr + payload)
        sock.shutdown(socket.SHUT_WR)

        def read_exact(n):
            buf = bytearray()
            while len(buf) < n:
                chunk = sock.recv(n - len(buf))
                if not chunk:
                    raise RuntimeError("unexpected EOF on UDS socket")
                buf.extend(chunk)
            return bytes(buf)

        resp_len = struct.unpack(">I", read_exact(4))[0]
        resp = json.loads(read_exact(resp_len).decode("utf-8"))
        check(resp.get("v") == 1 and resp.get("id") == req_id, resp)
        check(resp.get("ok") is True, resp)
        data = b""
        if op == "get":
            data = read_exact(int(resp["body"]["bytes"]))
            check(sha256_hex(data) == resp["body"]["sha256"], "UDS digest mismatch")
        return resp["body"], data
    finally:
        sock.close()


@contextmanager
def orca_verify_server(binary, home, env):
    doc = json.loads(sp.check_output([binary, "orca", "verify", "doctor"], env=env, timeout=30))
    pins = doc["pins"]
    wenv = dict(
        env,
        HIRAM_ORCA_VERIFY_WORKER_SHA256=pins["workerSha256"],
        HIRAM_ORCA_VERIFY_INTERPRETER_SHA256=pins["interpreterSha256"],
        HIRAM_ORCA_VERIFY_RULES_SHA256=pins["rulesSha256"],
    )
    proc = sp.Popen(
        [binary, "orca", "verify", "serve"],
        env=wenv,
        stdin=sp.DEVNULL,
        stdout=sp.DEVNULL,
        stderr=sp.DEVNULL,
    )
    sock_path = Path(home) / "orca-verify/run/worker.sock"
    try:
        deadline = time.monotonic() + 20.0
        caps = None
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                raise RuntimeError(f"orca-verify exited early with rc={proc.returncode}")
            if sock_path.exists():
                try:
                    caps, _ = uds_call(sock_path, None, "capabilities", {})
                    if caps.get("ready"):
                        break
                except Exception:
                    pass
            time.sleep(0.02)
        check(caps is not None and caps.get("ready"), f"orca-verify did not become ready: {caps}")
        yield caps
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except sp.TimeoutExpired:
            proc.kill()
            proc.wait()


@contextmanager
def tamper_proxy(real_receipt, real_metrics):
    real_sha = sha256_hex(real_receipt)
    altered_obj = json.loads(real_receipt.decode("utf-8"))
    for item in altered_obj["artifacts"]:
        if item["role"] == "metrics":
            item["sha256"] = "f" * 64
    altered_receipt = json.dumps(altered_obj).encode("utf-8")
    altered_sha = sha256_hex(altered_receipt)

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            hdr = None
            body = b"{}"
            if self.path == "/v1/async/operations/missing-header/receipt":
                body = real_receipt
            elif self.path == "/v1/async/operations/wrong-expected/receipt":
                hdr = real_sha
                body = real_receipt
            elif self.path == "/v1/async/operations/altered-desc/receipt":
                hdr = altered_sha
                body = altered_receipt
            elif self.path == "/v1/async/operations/altered-desc/artifacts/metrics":
                body = real_metrics
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            if hdr is not None:
                self.send_header("X-Hiram-Receipt-Sha256", hdr)
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):
            return

    srv = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        srv.shutdown()
        srv.server_close()


def complete(client, op, expect_status="succeeded"):
    deadline = time.monotonic() + 90
    while op["status"] in ("pending_admission", "queued", "running"):
        check(time.monotonic() < deadline, op)
        time.sleep(0.03)
        op = client.lookup_operation(op["key"])
    check(op["status"] == expect_status, f"expected {expect_status}, got {op}")
    return op


def pack_stored_zip(entries):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
        for name, data in entries:
            zf.writestr(name, data)
    return buf.getvalue()


def doctor_env(binary, env, subcmd, prefix, mapping):
    pins = json.loads(sp.check_output([binary] + subcmd + ["doctor"], env=env, timeout=30))["pins"]
    wenv = dict(env)
    for json_key, suffix in mapping.items():
        wenv[f"{prefix}_{suffix}_SHA256"] = pins[json_key]
    return wenv, pins


def run(binary, home):
    env = {"HIRAM_HOME": home, "PATH": os.environ["PATH"], "HOME": home}
    token = secrets.token_hex(24)
    step = (ROOT / "workers/cam/examples/fixtures/nist_ftc_09_asme1_rd.stp").read_bytes()
    box_step = (ROOT / "workers/cam/tests/fixtures/box.step").read_bytes()
    nc_pass = (ROOT / "workers/cam/spec/v1/verify/program_pass.nc").read_bytes()
    nc_ctx = (ROOT / "workers/cam/tests/fixtures/context.json").read_bytes()

    cam_env, _ = doctor_env(
        binary, env, ["cam"], "HIRAM_CAM",
        {"workerSha256": "WORKER", "brepPackSha256": "BREP_PACK"},
    )
    cam_v2_env, _ = doctor_env(
        binary, env, ["cam", "analyze-v2"], "HIRAM_CAM_V2",
        {"workerSha256": "WORKER", "brepPackSha256": "BREP_PACK", "occtFpSha256": "OCCT_FP"},
    )
    verify_env, verify_pins = doctor_env(
        binary, env, ["cam", "verify"], "HIRAM_CAM_VERIFY",
        {
            "workerSha256": "WORKER",
            "interpreterSha256": "INTERPRETER",
            "rulesSha256": "RULES",
            "simulatorSha256": "SIMULATOR",
            "machineSha256": "MACHINE",
            "toolLibrarySha256": "TOOL_LIBRARY",
        },
    )
    verify_v2_env, _ = doctor_env(
        binary, env, ["cam", "verify-v2"], "HIRAM_CAM_VERIFY_V2",
        {
            "workerSha256": "WORKER",
            "interpreterSha256": "INTERPRETER",
            "cvmIrSha256": "CVM_IR",
            "rulesSha256": "RULES",
            "simulatorSha256": "SIMULATOR",
            "machineSha256": "MACHINE",
            "toolLibrarySha256": "TOOL_LIBRARY",
        },
    )

    gateway = [binary, "serve", "--listen", "127.0.0.1:0"]
    api_env = dict(env, HIRAM_API_TOKEN=token)
    key = "ftc09-volume"

    with ExitStack() as stack:
        cam_caps = stack.enter_context(server([binary, "cam", "serve"], cam_env))
        cam_v2_caps = stack.enter_context(server([binary, "cam", "analyze-v2", "serve"], cam_v2_env))
        v1_caps = stack.enter_context(server([binary, "cam", "verify", "serve"], verify_env))
        v2_caps = stack.enter_context(server([binary, "cam", "verify-v2", "serve"], verify_v2_env))
        for c in (cam_caps, cam_v2_caps, v1_caps, v2_caps):
            check(c["ready"], c)

        with server(gateway, api_env) as startup:
            url = "http://" + startup["listen"]
            client = HiramClient(url, token)

            # 1. Capabilities + independence while orca-verify is offline
            gw_caps = client.capabilities()
            check(gw_caps.get("unavailableOperations") == [], gw_caps)
            for prof in ("cam", "cam-v2", "cam-verify", "cam-verify-v2"):
                check(gw_caps["profiles"][prof]["ready"] is True, gw_caps)
            check(gw_caps["profiles"]["orca-verify"]["ready"] is False, gw_caps)
            ops = {item["id"]: item for item in gw_caps["operations"]}
            for required_op in ("file.analyze", "file.volume", "file.surface_area", "file.mass",
                                "file.center_of_mass", "file.convert", "cam.verify", "cam.verify.v2",
                                "fdm.verify"):
                check(required_op in ops, f"missing {required_op}")
            pairs = {(p["source"], p["target"], p["fidelityClass"]) for p in ops["file.convert"]["formatPairs"]}
            check(("step", "glb", "preview_tessellation") in pairs and ("step", "stl", "certified_mesh") in pairs, pairs)

            try:
                client.fdm_verify("ftc09-fdm-unavail", gcode_bytes=b"G28\n")
                raise RuntimeError("expected 503 for unstarted orca-verify")
            except HiramApiError as exc:
                check(exc.status == 503 and exc.code in ("unavailable", "profile_unavailable"), exc)

            # 2. file.analyze, file.volume, file.surface-area, file.convert (GLB reuse)
            op = complete(client, client.file_volume(key, step))
            receipt_hash = op["receiptSha256"]
            try:
                client.get_receipt(key, "0" * 64)
                raise RuntimeError("expected digest_mismatch for wrong expected receipt")
            except HiramApiError as exc:
                check(exc.code == "digest_mismatch", exc)
            receipt_raw = client.get_receipt(key, receipt_hash)
            receipt = json.loads(receipt_raw.decode("utf-8"))
            check(receipt["authority"] == cam_caps["authority"] and receipt["key"] == op["workerKey"], op)
            roles = {item["role"]: item for item in receipt["artifacts"]}
            check(set(roles) == {"metrics", "glb", "face_map", "features"}, roles)
            metrics_raw, _ = client.get_artifact(key, "metrics")
            metrics = json.loads(metrics_raw.decode("utf-8"))
            check(metrics["stepSha256"] == sha256_hex(step), metrics)
            check(math.isclose(metrics["volumeMm3"], 136445.10482466, rel_tol=0, abs_tol=1e-6), metrics)
            check(math.isclose(metrics["areaMm2"], 96614.23380063, rel_tol=0, abs_tol=1e-6), metrics)
            check(op["projection"]["volumeMm3"] == metrics["volumeMm3"], op)

            # Direct UDS parity against $HIRAM_HOME/cam/run/worker.sock
            cam_sock = Path(home) / "cam/run/worker.sock"
            uds_snap, _ = uds_call(cam_sock, cam_caps["authority"], "lookup", {"key": op["workerKey"]})
            check(uds_snap["jobId"] == op["jobId"] and uds_snap["receiptSha256"] == receipt_hash, uds_snap)
            _, uds_receipt = uds_call(
                cam_sock, cam_caps["authority"], "get",
                {"key": op["workerKey"], "receiptSha256": receipt_hash, "role": "receipt"},
            )
            check(uds_receipt == receipt_raw, "UDS receipt mismatch")
            _, uds_metrics = uds_call(
                cam_sock, cam_caps["authority"], "get",
                {"key": op["workerKey"], "receiptSha256": receipt_hash, "role": "metrics"},
            )
            check(uds_metrics == metrics_raw, "UDS metrics mismatch")

            area_op = complete(client, client.file_surface_area("ftc09-area", step))
            check(math.isclose(area_op["projection"]["areaMm2"], 96614.23380063, rel_tol=0, abs_tol=1e-6), area_op)
            analyze_op = complete(client, client.file_analyze("ftc09-analyze", step))
            check(analyze_op["status"] == "succeeded", analyze_op)
            preview = client.file_convert("ftc09-preview", source_analysis_key=key)
            check(preview["receiptSha256"] == receipt_hash, preview)

            # Custom (non-allowlisted) closed solid, including path/bytes replay, geometry
            # projections and both formats from the same retained v2 report.
            custom = Path(home) / "customer part.step"
            custom.write_bytes(box_step + b"\n")
            analysis = complete(client, client.file_analyze_path("custom-analysis", custom))
            check(analysis["profile"] == "cam-v2", analysis)
            check(math.isclose(analysis["projection"]["metrics"]["volumeMm3"], 144000, abs_tol=1e-6), analysis)
            report, digest = client.get_artifact("custom-analysis", "report")
            check(digest == analysis["projection"]["metricsRoleSha256"], digest)
            check(json.loads(report)["stepSha256"] == sha256_hex(custom.read_bytes()), report[:64])
            again = client.file_analyze("custom-analysis", custom.read_bytes())
            check(again["receiptSha256"] == analysis["receiptSha256"], again)
            area = complete(client, client.file_surface_area_path("custom-area", custom))
            check(math.isclose(area["projection"]["areaMm2"], 22480, abs_tol=1e-6), area)
            for fmt in ("glb", "stl"):
                preview = client.file_convert("custom-" + fmt, target_format=fmt, source_analysis_key="custom-analysis")
                check(preview["receiptSha256"] == analysis["receiptSha256"], preview)
                data, _ = client.get_artifact("custom-" + fmt, fmt)
                check(len(data) > 84, fmt)

            # 3. file.mass, file.center-of-mass, file.convert (certified STL), 400 bad_density, 422 invalid_geometry
            water_rho = {"mode": "uniform", "densityGPerMm3": 0.001, "source": "water-1g-cm3"}
            try:
                client.file_mass("box-bad-rho", box_step, {"mode": "uniform", "densityGPerMm3": 0.0, "source": "zero"})
                raise RuntimeError("expected 400 bad_density")
            except HiramApiError as exc:
                check(exc.status == 400 and exc.code == "bad_density", exc)

            mass_op = complete(client, client.file_mass("box-mass", box_step, water_rho))
            check(math.isclose(mass_op["projection"]["totalMassG"], 144.0, abs_tol=1e-6), mass_op)
            com_op = complete(client, client.file_center_of_mass("box-com", box_step, water_rho))
            check(math.isclose(com_op["projection"]["centerOfMassMm"][0], 50.0, abs_tol=1e-6), com_op)

            stl_op = complete(client, client.file_convert("box-stl", target_format="stl", step_bytes=box_step))
            stl_bytes, _ = client.get_artifact("box-stl", "stl")
            check(len(stl_bytes) > 84, "STL too small")
            stl_reuse = client.file_convert("box-stl-reuse", target_format="stl", source_analysis_key="box-mass")
            check(stl_reuse["receiptSha256"] == mass_op["receiptSha256"], stl_reuse)

            open_step = box_step.replace(
                b"#16 = CLOSED_SHELL('',(#17,#137,#237,#284,#331,#338));",
                b"#16 = CLOSED_SHELL('',(#17,#137,#237,#284,#331));",
            )
            check(open_step != box_step, "open-shell mutation failed")
            try:
                open_op = complete(client, client.file_mass("box-open", open_step, water_rho), expect_status="failed")
                check(open_op.get("code") == "invalid_geometry", open_op)
                client.file_mass("box-open", open_step, water_rho)
                raise RuntimeError("expected 422 invalid_geometry on replay")
            except HiramApiError as exc:
                check(exc.status == 422 and exc.code == "invalid_geometry", exc)

            # 4. cam.verify (pass, fail, AND unknown unqualified arc!)
            arc_unknown = (
                b"%\nO1002 (ARC UNKNOWN)\nG90 G94 G17 G21 G40 G49 G80\nG54\nT1 M6\nS6000 M3\n"
                b"G0 X30.000 Y40.000 Z25.000\nG0 Z5.000\nG1 Z-1.000 F200.0\n"
                b"G3 X40.000 Y40.000 I5.000 J0.000 F400.0\nG0 Z25.000\nM5\nM30\n%\n"
            )
            for verdict, prog in [
                ("pass", nc_pass),
                ("fail", nc_pass.replace(b"Z-1.000", b"Z-2.060")),
                ("unknown", arc_unknown),
            ]:
                nc_key = "nc-" + verdict
                nc_op = complete(client, client.cam_verify(nc_key, prog, nc_ctx))
                check(
                    nc_op["projection"]["verdict"] == verdict
                    and nc_op["projection"]["authorizesProduction"] is False,
                    nc_op,
                )
                findings = json.loads(client.get_artifact(nc_key, "findings")[0].decode("utf-8"))
                check(findings["verdict"] == verdict and findings["pins"] == verify_pins, findings)

            # 5. cam.verify.v2 (pass, gouge fail with certified STL, PreviewOnly rejected 422)
            import base64
            cert_ref = {
                "stepSha256": sha256_hex(box_step),
                "stepBytes": len(box_step),
                "fidelity": "certified_mesh",
                "epsChordMm": 0.005,
                "modelToSetup": [1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 1.0],
            }
            preview_ref = dict(cert_ref, fidelity="preview_only", epsChordMm=0.08)
            try:
                client.cam_verify_v2(
                    "v2-preview", nc_pass, nc_ctx,
                    {
                        "controllerDialect": "linuxcnc-3axis-v1",
                        "meshBase64": base64.b64encode(stl_bytes).decode("ascii"),
                        "modelReference": preview_ref,
                    },
                )
                raise RuntimeError("expected 422 preview_only_model")
            except HiramApiError as exc:
                check(exc.status == 422 and exc.code == "preview_only_model", exc)

            for verdict, prog in [
                ("pass", nc_pass.replace(b"Z-1.000", b"Z-2.000")),
                ("fail", nc_pass.replace(b"Z-1.000", b"Z-2.060")),
            ]:
                v2_key = "v2-" + verdict
                v2_op = complete(
                    client,
                    client.cam_verify_v2(
                        v2_key, prog, nc_ctx,
                        {
                            "controllerDialect": "linuxcnc-3axis-v1",
                            "meshBase64": base64.b64encode(stl_bytes).decode("ascii"),
                            "modelReference": cert_ref,
                            "dexelPitchMm": 2.0,
                        },
                    ),
                )
                check(
                    v2_op["projection"]["verdict"] == verdict
                    and v2_op["projection"]["authorizesProduction"] is False
                    and v2_op["projection"]["modelChecked"] is True,
                    v2_op,
                )

            # 6. Live orca-verify: pass, G6 mutation fail, unknown macro, digest_mismatch, and stop isolation
            fdm_dir = ROOT / "spec/v1/verify-fdm"
            fdm_policy = json.loads((fdm_dir / "policy_a1_mini_annulus.json").read_text("utf-8"))
            fdm_clean = (fdm_dir / "clean_annulus.gcode").read_bytes()
            fdm_mut04 = (fdm_dir / "mut04_flow_ceiling.gcode").read_bytes()
            fdm_unknown = (fdm_dir / "neg_unknown_macro.gcode").read_bytes()

            with orca_verify_server(binary, home, env):
                check(client.capabilities()["profiles"]["orca-verify"]["ready"] is True, "orca-verify not ready")
                for verdict, gcode in [("pass", fdm_clean), ("fail", fdm_mut04), ("unknown", fdm_unknown)]:
                    fkey = "fdm-" + verdict
                    fop = complete(
                        client,
                        client.fdm_verify(fkey, gcode_bytes=gcode, policy=fdm_policy, dialect="marlin"),
                    )
                    check(
                        fop["projection"]["verdict"] == verdict
                        and fop["projection"]["authorizesProduction"] is False,
                        fop,
                    )
                tampered_pkg = pack_stored_zip([("Metadata/plate_1.gcode", fdm_clean + b"; tamper\n")])
                try:
                    dm_op = complete(
                        client,
                        client.fdm_verify(
                            "fdm-dm",
                            package_bytes=tampered_pkg,
                            policy=fdm_policy,
                            dialect="marlin",
                            slice_receipt_sha256="7" * 64,
                            expected_gcode_sha256=sha256_hex(fdm_clean),
                        ),
                        expect_status="failed",
                    )
                    check(dm_op.get("code") == "digest_mismatch", dm_op)
                    client.fdm_verify(
                        "fdm-dm",
                        package_bytes=tampered_pkg,
                        policy=fdm_policy,
                        dialect="marlin",
                        slice_receipt_sha256="7" * 64,
                        expected_gcode_sha256=sha256_hex(fdm_clean),
                    )
                    raise RuntimeError("expected 422 digest_mismatch on replay")
                except HiramApiError as exc:
                    check(exc.status == 422 and exc.code == "digest_mismatch", exc)

            # After stopping orca-verify, other profiles remain healthy!
            check(client.capabilities()["profiles"]["orca-verify"]["ready"] is False, "expected offline")
            check(client.lookup_operation(key)["status"] == "succeeded", "cam lookup broken")

        # 7. Restart gateway cleanly -> verify REST, CLI, MCP, SSE, and ALL 4 SDKs + live tampering proxy!
        with server(gateway, api_env) as startup, tamper_proxy(receipt_raw, metrics_raw) as t_url:
            url = "http://" + startup["listen"]
            client = HiramClient(url, token)
            replay = client.file_volume(key, step)
            check(replay["jobId"] == op["jobId"] and replay["receiptSha256"] == receipt_hash, replay)

            # Live incremental SSE check via Python SDK
            with client.iter_events(key) as stream:
                ev = next(stream)
                check(ev.event == "snapshot" and json.loads(ev.data)["receiptSha256"] == receipt_hash, ev)

            # CLI parity check (`hiram file lookup`)
            cli_out = sp.check_output(
                [binary, "file", "lookup", "--url", url, "--token", token, "--key", key],
                timeout=30,
            )
            cli_op = json.loads(cli_out.decode("utf-8"))
            check(cli_op["jobId"] == op["jobId"] and cli_op["receiptSha256"] == receipt_hash, cli_op)

            # MCP stdio parity check (`hiram mcp serve`)
            mcp_input = "\n".join([
                json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}}),
                json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "hiram_operation_lookup", "arguments": {"key": key}}}),
            ]) + "\n"
            mcp_out = sp.check_output(
                [binary, "mcp", "serve", "--url", url, "--token", token],
                input=mcp_input.encode("utf-8"),
                timeout=30,
            ).decode("utf-8")
            mcp_msgs = [json.loads(line) for line in mcp_out.strip().splitlines()]
            check(mcp_msgs[1]["result"]["structuredContent"]["receiptSha256"] == receipt_hash, mcp_msgs)

            print("Replaying FTC 09 receipt + live tamper vectors through all four SDKs", receipt_hash, flush=True)
            sdk_env = dict(
                os.environ,
                HIRAM_TEST_API_URL=url,
                HIRAM_TEST_API_TOKEN=token,
                HIRAM_TEST_KEY=key,
                HIRAM_TEST_RECEIPT_SHA256=receipt_hash,
                HIRAM_TEST_STEP_PATH=str(ROOT / "workers/cam/examples/fixtures/nist_ftc_09_asme1_rd.stp"),
                HIRAM_TEST_TAMPER_URL=t_url,
            )
            sp.run(["sh", "sdk/check-codegen.sh"], cwd=ROOT, env=sdk_env, check=True, timeout=300)
            check(client.ack_operation(key, receipt_hash)["availability"] == "acknowledged", key)
            print("OK: live 5-worker matrix, UDS/CLI/MCP parity, SSE, and 4-SDK live + tamper checks passed.", flush=True)


if __name__ == "__main__":
    binary = resolve_binary()
    # Keep the socket name short on Darwin.
    with tempfile.TemporaryDirectory(prefix="hsdk-", dir="/tmp") as home:
        run(str(binary), home)
