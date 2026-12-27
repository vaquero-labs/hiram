"""Verify one macOS executable in an empty home with both real engines."""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

from argparse import ArgumentParser


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def digest(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for block in iter(lambda: f.read(1024*1024), b""):
            h.update(block)
    return h.hexdigest()


def verify(args, work):
    exe = work / "hiram"
    shutil.copy2(args.executable, exe)
    checksum = digest(exe)
    require(checksum == digest(args.executable), "copy changed")
    env = dict(HOME=str(work), HIRAM_HOME=str(work / ".hiram"), PATH="/usr/bin:/bin")
    subprocess.run(["/usr/bin/codesign", "--verify", "--strict", exe], check=True)
    libs = subprocess.check_output(["/usr/bin/otool", "-L", exe], text=True)
    require(all(line.strip().startswith(("/usr/lib/", "/System/Library/Frameworks/")) for line in libs.splitlines()[1:]), libs)

    def call(*cmd):
        return subprocess.check_output([exe, *cmd], cwd=work, env=env, timeout=1000, text=True)

    version = call("--version").strip()
    require(version == "hiram 0.0.2-beta", version)
    for name in ("orca", "cam"):
        require(call(name, "--version").strip() == version.replace("hiram", "hiram-"+name), name)
    require("Mixed" in call("perf"), "benchmark missing")
    require("GNU AFFERO" in call("notices"), "license missing")
    result = dict(version=version, sha256=checksum, bytes=exe.stat().st_size)
    # Exercise the commands directly before installing compatibility links.
    print("Installing CAM", flush=True)
    cam = json.loads(call("cam", "install"))
    require(cam == json.loads(call("cam", "doctor")), "CAM pins changed")
    require(cam["pins"]["workerSha256"] == checksum, "unexpected CAM executable")
    require(json.loads(call("cam", "demo"))["requiresReview"], "missing review flag")
    folder = work / "cam-result"
    metrics = json.loads((folder / "metrics.json").read_bytes())
    mapping = json.loads((folder / "face_map.json").read_bytes())
    require(mapping["glbSha256"] == digest(folder / "preview.glb"), "preview digest mismatch")
    require(metrics["faces"] == len(mapping["faces"]) == 158 and metrics["triangles"] == 6628,
            "unexpected FTC 09 geometry")
    result["cam"] = dict(pins=cam["pins"], faces=metrics["faces"], triangles=metrics["triangles"])
    require(not (work / ".hiram/cam/packs").exists(), "unexpected CAM runtime pack")
    verify = json.loads(call("cam", "verify", "doctor"))
    require(verify["pins"]["workerSha256"] == checksum, "unexpected verifier executable")
    result["verify"] = verify
    print("Installing FDM", flush=True)
    orca = json.loads(call("orca", "install", "--engine-only"))
    require(orca["pins"] == json.loads(call("orca", "doctor"))["pins"], "FDM pins changed")
    require(orca["pins"]["workerSha256"] == checksum, "unexpected FDM executable")
    require(json.loads(call("orca", "demo"))["ok"], "FDM demo failed")
    result["orca"] = dict(pins=orca["pins"])
    for mode in ("--stdio", "--socket", "--one-shot"):
        print("Verifying", mode, flush=True)
        folder = work / mode[2:]
        flags = [] if mode == "--socket" else [mode]
        report = json.loads(call("orca", "prove", *flags, folder))
        seconds = [report[k]["estimates"]["timeSeconds"] for k in ("baseline", "reinforced")]
        require(seconds == [744.684, 760.756], seconds)
        subprocess.run(["/usr/bin/shasum", "-a", "256", "-c", "SHA256SUMS"], check=True,
                       cwd=folder, stdout=subprocess.DEVNULL)
        result["orca"][mode[2:]] = seconds
    require(not (work / ".hiram/bin/hiram-orca").exists(), "unexpected dependency on a sibling")
    call("orca", "install")
    installed = work / ".hiram/bin"
    require((installed / "hiram").samefile(installed / "hiram-orca"), "expected a single installed binary")
    require((installed / "hiram").samefile(installed / "hiram-cam"), "unexpected CAM sibling")
    alias = subprocess.check_output([installed / "hiram-cam", "doctor"], env=env, cwd=work, text=True)
    require(json.loads(alias) == cam, "CAM alias selected a different worker")
    require(digest(installed / "hiram") == checksum, "installed binary changed")
    return result


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("executable", type=Path)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="hr-") as tmp:
        result = verify(args, Path(tmp))
    text = json.dumps(result, indent=2)
    print(text)
    if args.out:
        with args.out.open("x") as f:
            f.write(text + "\n")


if __name__ == "__main__":
    main()
