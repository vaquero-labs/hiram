"""Exercise generated clients with the STEP and NC workers on isolated loopback."""
import json
import math
import os
from pathlib import Path
import secrets
import select
import subprocess as sp
import sys
import tempfile
import time
from contextlib import contextmanager

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "sdk/python"))
from hiram_sdk import HiramClient, HiramApiError, sha256_hex


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


@contextmanager
def server(command, env):
    proc = sp.Popen(command, env=env, stdin=sp.DEVNULL, stderr=sp.PIPE)
    try:
        check(select.select([proc.stderr], [], [], 30)[0], f"No startup record from {command}")
        line = proc.stderr.readline()
        check(line.startswith(b"{"), f"Startup failed for {command}: {line!r}")
        yield json.loads(line)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except sp.TimeoutExpired:
            proc.kill()
            proc.wait()
            raise
        finally:
            proc.stderr.close()


def complete(client, op):
    deadline = time.monotonic() + 90
    while op["status"] in ("pending_admission", "queued", "running"):
        check(time.monotonic() < deadline, op)
        time.sleep(0.05)
        op = client.lookup_operation(op["key"])
    check(op["status"] == "succeeded", op)
    return op


def verify_nc(binary, env, gateway, api_env, token):
    command = [binary, "cam", "verify"]
    pins = json.loads(sp.check_output(command + ["doctor"], env=env, timeout=30))["pins"]
    worker_env = env.copy()
    for key in ("worker", "interpreter", "rules", "simulator", "machine", "toolLibrary"):
        name = "TOOL_LIBRARY" if key == "toolLibrary" else key.upper()
        worker_env[f"HIRAM_CAM_VERIFY_{name}_SHA256"] = pins[key + "Sha256"]
    nc = (ROOT / "workers/cam/spec/v1/verify/program_pass.nc").read_bytes()
    context = (ROOT / "workers/cam/tests/fixtures/context.json").read_bytes()
    with server(command + ["serve"], worker_env) as caps, server(gateway, api_env) as startup:
        check(caps["ready"] and caps["pins"] == pins, caps)
        client = HiramClient("http://" + startup["listen"], token)
        for expected, program in [("pass", nc), ("fail", nc.replace(b"Z-1.000", b"Z-2.060"))]:
            key = "nc-" + expected
            op = complete(client, client.cam_verify(key, program, context))
            projection = op["projection"]
            check(projection["verdict"] == expected and projection["authorizesProduction"] is False, op)
            findings = json.loads(client.get_artifact(key, "findings")[0])
            check(findings["verdict"] == expected and findings["pins"] == pins, findings)
            check(findings["programSha256"] == sha256_hex(program), findings)
            check(findings["contextSha256"] == sha256_hex(context), findings)
            check(client.ack_operation(key, op["receiptSha256"])["availability"] == "acknowledged", key)
        print("Verified NC pass and gouge verdicts through the gateway", flush=True)


def run(binary, home):
    env = {"HIRAM_HOME": home, "PATH": os.environ["PATH"], "HOME": home}
    token = secrets.token_hex(24)
    key = "ftc09-volume"
    step = (ROOT / "workers/cam/examples/fixtures/nist_ftc_09_asme1_rd.stp").read_bytes()
    pins = json.loads(sp.check_output([binary, "cam", "doctor"], env=env, timeout=30))["pins"]
    worker_env = dict(env, HIRAM_CAM_WORKER_SHA256=pins["workerSha256"],
                      HIRAM_CAM_BREP_PACK_SHA256=pins["brepPackSha256"])
    gateway = [binary, "serve", "--listen", "127.0.0.1:0"]
    api_env = dict(env, HIRAM_API_TOKEN=token)
    with server([binary, "cam", "serve"], worker_env) as caps:
        check(caps["ready"], caps)
        with server(gateway, api_env) as startup:
            client = HiramClient("http://" + startup["listen"], token)
            gw_caps = client.capabilities()
            check(gw_caps.get("unavailableOperations") == [], gw_caps)
            ops = {item["id"]: item for item in gw_caps.get("operations", [])}
            for required_op in ("file.mass", "file.center_of_mass", "fdm.verify", "cam.verify.v2"):
                check(required_op in ops, f"missing {required_op} in capabilities: {list(ops)}")
            pairs = {(p["source"], p["target"], p["fidelityClass"]) for p in ops["file.convert"].get("formatPairs", [])}
            check(("step", "glb", "preview_tessellation") in pairs and ("step", "stl", "certified_mesh") in pairs, pairs)

            # Negative vectors against live gateway (fail-closed density + independent fdm.verify availability)
            try:
                client.file_mass(
                    "ftc09-bad-density",
                    step,
                    {"mode": "uniform", "densityGPerMm3": 0.0, "source": "live-neg"},
                )
                raise RuntimeError("expected 400 bad_density")
            except HiramApiError as exc:
                check(exc.status == 400 and exc.code == "bad_density", exc)

            try:
                client.fdm_verify("ftc09-fdm-unavail", gcode_bytes=b"G28\n")
                raise RuntimeError("expected 503 unavailable for unstarted orca-verify")
            except HiramApiError as exc:
                check(exc.status == 503 and exc.code in ("unavailable", "profile_unavailable"), exc)

            op = complete(client, client.file_volume(key, step))
            receipt_hash = op["receiptSha256"]
            try:
                client.get_receipt(key, "0" * 64)
                raise RuntimeError("expected digest_mismatch for wrong expected receipt")
            except HiramApiError as exc:
                check(exc.code == "digest_mismatch", exc)
            receipt = json.loads(client.get_receipt(key, receipt_hash))
            check(receipt["authority"] == caps["authority"] and receipt["key"] == op["workerKey"], op)
            check(receipt["manifestSha256"] == op["manifestSha256"], op)
            roles = {item["role"]: item for item in receipt["artifacts"]}
            check(set(roles) == {"metrics", "glb", "face_map", "features"}, roles)
            metrics = json.loads(client.get_artifact(key, "metrics")[0])
            check(metrics["stepSha256"] == sha256_hex(step), metrics)
            check(math.isclose(metrics["volumeMm3"], 136445.10482466, rel_tol=0, abs_tol=1e-6), metrics)
            check(math.isclose(metrics["areaMm2"], 96614.23380063, rel_tol=0, abs_tol=1e-6), metrics)
            check(op.get("projection", {}).get("volumeMm3") == metrics["volumeMm3"], op)
            preview = client.file_convert("ftc09-preview", source_analysis_key=key)
            check(preview["receiptSha256"] == receipt_hash, preview)
            for role in roles:
                data, digest = client.get_artifact("ftc09-preview", role)
                check(len(data) == roles[role]["bytes"] and digest == roles[role]["sha256"], role)
        with server(gateway, api_env) as startup:
            url = "http://" + startup["listen"]
            client = HiramClient(url, token)
            replay = client.file_volume(key, step)
            check(replay["jobId"] == op["jobId"] and replay["receiptSha256"] == receipt_hash, replay)
            print("Replaying one FTC 09 receipt through all four SDKs", receipt_hash, flush=True)
            sdk_env = dict(os.environ, HIRAM_TEST_API_URL=url, HIRAM_TEST_API_TOKEN=token,
                           HIRAM_TEST_KEY=key, HIRAM_TEST_RECEIPT_SHA256=receipt_hash)
            sp.run(["sh", "sdk/check-codegen.sh"], cwd=ROOT, env=sdk_env, check=True, timeout=300)
            check(client.ack_operation(key, receipt_hash)["availability"] == "acknowledged", key)
    verify_nc(binary, env, gateway, api_env, token)


if __name__ == "__main__":
    binary = Path(sys.argv[1] if len(sys.argv) > 1 else ROOT / "target/debug/hiram").resolve()
    # Keep the socket name short on Darwin.
    with tempfile.TemporaryDirectory(prefix="hiram-sdk-", dir="/tmp") as home:
        run(binary, home)
