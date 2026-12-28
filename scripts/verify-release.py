#!/usr/bin/env python3
"""Verify one Hiram release binary offline with link-map allowlists, SBOM checks,
honest macOS notarization / Linux offline signing status, and real engine checks."""

from __future__ import annotations

from argparse import ArgumentParser
import hashlib
import json
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile


MACOS_SYSTEM_PREFIXES = ("/usr/lib/", "/System/Library/Frameworks/")
MACOS_SHARED_OCCT_RE = re.compile(
    r"^(@rpath/|@loader_path/(\.\./lib/occt/)?|@executable_path/\.\./lib/occt/)libTK[A-Za-z0-9_]+(\.[0-9]+)*\.dylib$"
)

LINUX_SYSTEM_NEEDED_RE = re.compile(
    r"^(libc|libm|libdl|libpthread|librt|libgcc_s|libstdc\+\+|libsqlite3|libcrypto|ld-linux-[a-z0-9_-]+)\.so(\.[0-9]+)*$"
)
LINUX_SHARED_OCCT_RE = re.compile(r"^libTK[A-Za-z0-9_]+\.so(\.[0-9]+)*$")


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def digest(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def parse_otool_libs(otool_l_output: str) -> list[str]:
    libs: list[str] = []
    for line in otool_l_output.splitlines()[1:]:
        stripped = line.strip()
        if not stripped:
            continue
        lib = stripped.split(" (", 1)[0].strip()
        libs.append(lib)
    return libs


def parse_otool_rpaths(otool_load_output: str) -> list[str]:
    rpaths: list[str] = []
    lines = otool_load_output.splitlines()
    for i, line in enumerate(lines):
        if "cmd LC_RPATH" in line:
            for follow in lines[i + 1 : i + 5]:
                m = re.search(r"path\s+(.+?)\s+\(offset", follow)
                if m:
                    rpaths.append(m.group(1).strip())
                    break
    return rpaths


def validate_macos_dynamic_links(
    otool_l_output: str, otool_load_output: str, occt_mode: str
) -> dict:
    libs = parse_otool_libs(otool_l_output)
    rpaths = parse_otool_rpaths(otool_load_output)
    allow_shared_occt = occt_mode in ("shared", "auto")
    occt_libs: list[str] = []
    disallowed: list[str] = []

    for lib in libs:
        if lib.startswith(MACOS_SYSTEM_PREFIXES):
            if "libarchive" in lib:
                disallowed.append(lib)
            continue
        if allow_shared_occt and MACOS_SHARED_OCCT_RE.match(lib):
            occt_libs.append(lib)
            continue
        disallowed.append(lib)

    bad_rpaths = [
        rp
        for rp in rpaths
        if not rp.startswith(("@loader_path", "@executable_path"))
    ]
    if occt_mode == "shared" and not occt_libs:
        raise RuntimeError("expected shared OCCT libTK*.dylib entries in otool -L")
    if occt_mode == "static" and occt_libs:
        raise RuntimeError(f"unexpected shared OCCT libs in static build: {occt_libs}")
    if disallowed:
        raise RuntimeError(f"disallowed macOS dynamic links: {disallowed}")
    if bad_rpaths:
        raise RuntimeError(f"leaked non-relative LC_RPATH entries: {bad_rpaths}")

    return {
        "tool": "otool",
        "systemCount": len(libs) - len(occt_libs),
        "sharedOcctLibs": sorted(occt_libs),
        "rpaths": rpaths,
        "allowlistPassed": True,
    }


def parse_readelf_dynamic(readelf_d_output: str) -> tuple[list[str], list[str]]:
    needed: list[str] = []
    rpaths: list[str] = []
    for line in readelf_d_output.splitlines():
        m_need = re.search(r"\(NEEDED\)\s+Shared library:\s+\[([^\]]+)\]", line)
        if m_need:
            needed.append(m_need.group(1).strip())
            continue
        m_rp = re.search(r"\((?:RPATH|RUNPATH)\)\s+Library (?:rpath|runpath):\s+\[([^\]]+)\]", line)
        if m_rp:
            for item in m_rp.group(1).split(":"):
                item = item.strip()
                if item:
                    rpaths.append(item)
    return needed, rpaths


def validate_linux_dynamic_links(readelf_d_output: str, occt_mode: str) -> dict:
    needed, rpaths = parse_readelf_dynamic(readelf_d_output)
    allow_shared_occt = occt_mode in ("shared", "auto")
    occt_libs: list[str] = []
    disallowed: list[str] = []

    for lib in needed:
        if LINUX_SYSTEM_NEEDED_RE.match(lib):
            continue
        if allow_shared_occt and LINUX_SHARED_OCCT_RE.match(lib):
            occt_libs.append(lib)
            continue
        disallowed.append(lib)

    bad_rpaths = [rp for rp in rpaths if not rp.startswith("$ORIGIN")]
    if occt_mode == "shared" and not occt_libs:
        raise RuntimeError("expected shared OCCT libTK*.so entries in readelf -d")
    if occt_mode == "static" and occt_libs:
        raise RuntimeError(f"unexpected shared OCCT libs in static build: {occt_libs}")
    if disallowed:
        raise RuntimeError(f"disallowed Linux NEEDED libraries: {disallowed}")
    if bad_rpaths:
        raise RuntimeError(f"leaked non-$ORIGIN RPATH/RUNPATH entries: {bad_rpaths}")

    return {
        "tool": "readelf",
        "systemCount": len(needed) - len(occt_libs),
        "sharedOcctLibs": sorted(occt_libs),
        "rpaths": rpaths,
        "allowlistPassed": True,
    }


def check_dynamic_links(exe: Path, occt_mode: str) -> dict:
    sys_name = platform.system()
    if sys_name == "Darwin":
        libs_out = subprocess.check_output(["/usr/bin/otool", "-L", str(exe)], text=True)
        load_out = subprocess.check_output(["/usr/bin/otool", "-l", str(exe)], text=True)
        return validate_macos_dynamic_links(libs_out, load_out, occt_mode)
    if sys_name == "Linux":
        dyn_out = subprocess.check_output(["readelf", "-d", str(exe)], text=True)
        return validate_linux_dynamic_links(dyn_out, occt_mode)
    raise RuntimeError(f"Unsupported OS for dynamic link inspection: {sys_name}")


def inspect_macos_signing(exe: Path) -> dict:
    """Honest macOS code-signing & notarization check. Never fakes signed or notarized."""
    verify_proc = subprocess.run(
        ["/usr/bin/codesign", "--verify", "--strict", str(exe)],
        capture_output=True,
        text=True,
    )
    require(verify_proc.returncode == 0, f"codesign verify failed: {verify_proc.stderr}")

    info_proc = subprocess.run(
        ["/usr/bin/codesign", "-dvv", str(exe)],
        capture_output=True,
        text=True,
    )
    details = (info_proc.stdout or "") + "\n" + (info_proc.stderr or "")
    authorities = [
        line.split("=", 1)[1].strip()
        for line in details.splitlines()
        if line.startswith("Authority=")
    ]
    is_adhoc = "Signature=adhoc" in details or not authorities

    identities_proc = subprocess.run(
        ["/usr/bin/security", "find-identity", "-v", "-p", "codesigning"],
        capture_output=True,
        text=True,
    )
    has_dev_id = "Developer ID Application:" in (identities_proc.stdout or "")
    has_binary_dev_id = any(a.startswith("Developer ID Application:") for a in authorities)

    if is_adhoc or not has_binary_dev_id:
        return {
            "platform": "Darwin",
            "codesignStrict": True,
            "signing": "adhoc" if is_adhoc else "non_developer_id",
            "authorities": authorities,
            "hostHasDeveloperId": has_dev_id,
            "notarization": "blocked_no_identity",
        }

    spctl = subprocess.run(
        ["/usr/sbin/spctl", "--assess", "--type", "execute", "--verbose", str(exe)],
        capture_output=True,
        text=True,
    )
    notarized = spctl.returncode == 0 and "Notarized Developer ID" in (
        (spctl.stdout or "") + (spctl.stderr or "")
    )
    return {
        "platform": "Darwin",
        "codesignStrict": True,
        "signing": "developer_id",
        "authorities": authorities,
        "hostHasDeveloperId": has_dev_id,
        "notarization": "verified" if notarized else "blocked_not_notarized",
    }


def inspect_linux_offline_signatures(
    exe: Path, minisign_pub: Path | None, cosign_pub: Path | None
) -> dict:
    """Offline Linux `minisign` and `cosign --tlog-upload=false` verification hooks."""
    result: dict = {
        "platform": "Linux",
        "notarization": "not_applicable_linux",
        "minisign": {"status": "blocked_no_identity"},
        "cosign": {"status": "blocked_no_identity", "tlogUpload": False},
    }

    minisig = Path(str(exe) + ".minisig")
    if minisign_pub is not None:
        if not minisig.is_file():
            raise RuntimeError(f"missing minisign signature sidecar: {minisig}")
        if not shutil.which("minisign"):
            raise RuntimeError("minisign binary not found for offline signature verification")
        subprocess.run(
            ["minisign", "-Vm", str(exe), "-p", str(minisign_pub)],
            check=True,
            capture_output=True,
            text=True,
        )
        result["minisign"] = {
            "status": "verified",
            "signature": minisig.name,
            "publicKey": str(minisign_pub),
        }

    cosig = Path(str(exe) + ".cosign.sig")
    if cosign_pub is not None:
        if not cosig.is_file():
            raise RuntimeError(f"missing cosign signature sidecar: {cosig}")
        if not shutil.which("cosign"):
            raise RuntimeError("cosign binary not found for offline signature verification")
        subprocess.run(
            [
                "cosign",
                "verify-blob",
                "--offline",
                "--insecure-ignore-tlog",
                "--key",
                str(cosign_pub),
                "--signature",
                str(cosig),
                str(exe),
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        result["cosign"] = {
            "status": "verified",
            "tlogUpload": False,
            "signature": cosig.name,
            "publicKey": str(cosign_pub),
        }

    return result


def verify_sbom_dir(sbom_dir: Path) -> dict:
    verified = {}
    for expected in ("hiram.cdx.json", "hiram-cam.cdx.json", "hiram-orca.cdx.json", "libhiram_client.cdx.json"):
        p = sbom_dir / expected
        require(p.is_file(), f"missing SBOM file: {p}")
        doc = json.loads(p.read_text(encoding="utf-8"))
        require(doc.get("bomFormat") == "CycloneDX", f"bad bomFormat in {expected}")
        require(doc.get("specVersion") == "1.6", f"bad specVersion in {expected}")
        verified[expected] = {
            "sha256": digest(p),
            "components": len(doc.get("components", [])),
        }
    return verified


def run_smoke(exe_override: Path | None) -> dict:
    """Self-contained verification smoke test exercising macOS/Linux link allowlists,
    shared-OCCT leak rejection, honest notarization reporting, and Linux signing hooks."""
    # 1. macOS static & shared-OCCT otool allowlist tests + negative leak controls.
    sample_static_otool = (
        "hiram:\n"
        "\t/usr/lib/libc++.1.dylib (compatibility version 1.0.0)\n"
        "\t/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation (compatibility version 300.0.0)\n"
        "\t/System/Library/Frameworks/Security.framework/Versions/A/Security (compatibility version 1.0.0)\n"
        "\t/usr/lib/libsqlite3.dylib (compatibility version 9.0.0)\n"
        "\t/usr/lib/libSystem.B.dylib (compatibility version 1.0.0)\n"
    )
    res_mac_static = validate_macos_dynamic_links(sample_static_otool, "", "static")
    require(res_mac_static["allowlistPassed"], "macOS static allowlist failed")

    sample_shared_otool = (
        sample_static_otool
        + "\t@loader_path/../lib/occt/libTKDESTEP.8.0.1.dylib (compatibility version 8.0.0)\n"
        + "\t@rpath/libTKernel.8.0.1.dylib (compatibility version 8.0.0)\n"
    )
    sample_shared_rpath = "Load command 20\n          cmd LC_RPATH\n         path @loader_path/../lib/occt (offset 12)\n"
    res_mac_shared = validate_macos_dynamic_links(sample_shared_otool, sample_shared_rpath, "shared")
    require(len(res_mac_shared["sharedOcctLibs"]) == 2, "expected 2 shared OCCT dylibs")

    # Negative: leaked absolute build RPATH & Homebrew dylib MUST fail closed.
    leaked_rpath = "Load command 20\n          cmd LC_RPATH\n         path /tmp/build/occt/lib (offset 12)\n"
    try:
        validate_macos_dynamic_links(sample_shared_otool, leaked_rpath, "shared")
        raise AssertionError("leaked absolute LC_RPATH was not rejected")
    except RuntimeError:
        pass
    try:
        validate_macos_dynamic_links(sample_static_otool + "\t/opt/homebrew/lib/libfoo.dylib (v1)\n", "", "auto")
        raise AssertionError("Homebrew dylib was not rejected")
    except RuntimeError:
        pass

    # 2. Linux readelf -d shared-OCCT allowlist + negative libarchive / absolute RUNPATH controls.
    sample_linux_dyn = (
        " 0x0000000000000001 (NEEDED)             Shared library: [libTKDESTEP.so.8.0]\n"
        " 0x0000000000000001 (NEEDED)             Shared library: [libsqlite3.so.0]\n"
        " 0x0000000000000001 (NEEDED)             Shared library: [libcrypto.so.3]\n"
        " 0x0000000000000001 (NEEDED)             Shared library: [libc.so.6]\n"
        " 0x000000000000001d (RUNPATH)            Library runpath: [$ORIGIN/../lib/occt]\n"
    )
    res_lin_shared = validate_linux_dynamic_links(sample_linux_dyn, "shared")
    require(res_lin_shared["sharedOcctLibs"] == ["libTKDESTEP.so.8.0"], "Linux shared OCCT mismatch")
    try:
        validate_linux_dynamic_links(
            sample_linux_dyn + " 0x0000000000000001 (NEEDED) Shared library: [libarchive.so.13]\n",
            "shared",
        )
        raise AssertionError("disallowed libarchive.so.13 was not rejected")
    except RuntimeError:
        pass
    try:
        validate_linux_dynamic_links(
            sample_linux_dyn.replace("$ORIGIN/../lib/occt", "/build/target/native/lib"),
            "shared",
        )
        raise AssertionError("absolute Linux RUNPATH was not rejected")
    except RuntimeError:
        pass

    # 3. Linux offline signing hook reports honest blocked_no_identity when no keys supplied.
    lin_sig = inspect_linux_offline_signatures(Path("/nonexistent/hiram-linux"), None, None)
    require(lin_sig["minisign"]["status"] == "blocked_no_identity", "bad minisign default")
    require(lin_sig["cosign"]["status"] == "blocked_no_identity", "bad cosign default")
    require(lin_sig["cosign"]["tlogUpload"] is False, "cosign must disable tlog upload")

    out: dict = {
        "ok": True,
        "mode": "smoke",
        "host": f"{platform.system()}-{platform.machine()}",
        "macosAllowlistSmoke": res_mac_shared,
        "linuxAllowlistSmoke": res_lin_shared,
        "linuxSigningHook": lin_sig,
    }

    # 4. If a built `hiram` executable is provided (or present in target/debug), inspect it live!
    repo_root = Path(__file__).resolve().parent.parent
    candidate = exe_override
    if candidate is None:
        for p in (repo_root / "target/release/hiram", repo_root / "target/debug/hiram"):
            if p.is_file():
                candidate = p
                break
    if candidate is not None and candidate.is_file():
        out["liveBinary"] = {
            "path": str(candidate),
            "sha256": digest(candidate),
            "dynamicLinks": check_dynamic_links(candidate, "auto"),
        }
        if platform.system() == "Darwin":
            out["liveBinary"]["signing"] = inspect_macos_signing(candidate)
        inv = json.loads(subprocess.check_output([str(candidate), "inventory", "--json"], text=True))
        require(inv["artifact"] == "hiram" and inv["license"] == "AGPL-3.0-only", f"bad inventory: {inv}")
        cam_inv = json.loads(subprocess.check_output([str(candidate), "cam", "inventory", "--json"], text=True))
        require(cam_inv["artifact"] == "hiram-cam", f"bad cam inventory: {cam_inv}")
        cam_notices = subprocess.check_output([str(candidate), "cam", "notices"], text=True)
        require("NIST FTC 09" in cam_notices and "roxmltree" not in cam_notices, "bad cam notices")
        out["liveBinary"]["inventory"] = inv
        out["liveBinary"]["camInventory"] = cam_inv

    return out


def verify(args, work: Path):
    exe = work / "hiram"
    shutil.copy2(args.executable, exe)
    if args.occt_lib_dir is not None:
        dest_occt = work / "lib/occt"
        shutil.copytree(args.occt_lib_dir, dest_occt, symlinks=True)
    checksum = digest(exe)
    require(checksum == digest(args.executable), "copy changed")
    env = dict(HOME=str(work), HIRAM_HOME=str(work / ".hiram"), PATH="/usr/bin:/bin")

    link_report = check_dynamic_links(exe, args.occt_mode)
    if platform.system() == "Darwin":
        signing_report = inspect_macos_signing(exe)
    else:
        signing_report = inspect_linux_offline_signatures(exe, args.minisign_pub, args.cosign_pub)

    def call(*cmd):
        return subprocess.check_output([exe, *cmd], cwd=work, env=env, timeout=1000, text=True)

    version = call("--version").strip()
    require(version == "hiram 0.0.2-beta", version)
    for name in ("orca", "cam"):
        require(call(name, "--version").strip() == version.replace("hiram", "hiram-" + name), name)
    require("Mixed" in call("perf"), "benchmark missing")
    require("GNU AFFERO" in call("notices"), "license missing")
    inventory = json.loads(call("inventory", "--json"))
    require(inventory["artifact"] == "hiram" and inventory["license"] == "AGPL-3.0-only", "bad hiram inventory")
    cam_inventory = json.loads(call("cam", "inventory", "--json"))
    require(cam_inventory["artifact"] == "hiram-cam", "bad cam inventory")
    cam_notices = call("cam", "notices")
    require("NIST FTC 09" in cam_notices and "roxmltree" not in cam_notices, "bad cam notices")

    result = dict(
        version=version,
        sha256=checksum,
        bytes=exe.stat().st_size,
        dynamicLinks=link_report,
        signing=signing_report,
        notarization=signing_report["notarization"],
        inventory=inventory,
        camInventory=cam_inventory,
    )
    if args.sbom_dir is not None:
        result["sbom"] = verify_sbom_dir(args.sbom_dir)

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
    require(
        metrics["faces"] == len(mapping["faces"]) == 158 and metrics["triangles"] == 6628,
        "unexpected FTC 09 geometry",
    )
    result["cam"] = dict(pins=cam["pins"], faces=metrics["faces"], triangles=metrics["triangles"])
    require(not (work / ".hiram/cam/packs").exists(), "unexpected CAM runtime pack")
    verify_doc = json.loads(call("cam", "verify", "doctor"))
    require(verify_doc["pins"]["workerSha256"] == checksum, "unexpected verifier executable")
    result["verify"] = verify_doc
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
        sum_bin = "/usr/bin/shasum" if Path("/usr/bin/shasum").exists() else "sha256sum"
        sum_args = [sum_bin, "-a", "256", "-c", "SHA256SUMS"] if sum_bin.endswith("shasum") else [sum_bin, "-c", "SHA256SUMS"]
        subprocess.run(sum_args, check=True, cwd=folder, stdout=subprocess.DEVNULL)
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
    parser.add_argument("executable", nargs="?", type=Path, help="Path to built hiram binary")
    parser.add_argument("--out", type=Path, help="Write JSON verification report to new file")
    parser.add_argument(
        "--occt-mode",
        choices=["auto", "static", "shared", "none"],
        default="auto",
        help="Expected OCCT link mode for dynamic library allowlist",
    )
    parser.add_argument("--occt-lib-dir", type=Path, default=None, help="Staged lib/occt/ directory for shared OCCT")
    parser.add_argument("--sbom-dir", type=Path, default=None, help="Directory of CycloneDX 1.6 SBOMs to verify")
    parser.add_argument("--minisign-pub", type=Path, default=None, help="Linux offline minisign public key")
    parser.add_argument("--cosign-pub", type=Path, default=None, help="Linux offline cosign public key (--tlog-upload=false)")
    parser.add_argument("--smoke", action="store_true", help="Run fast offline release-verification smoke checks")
    args = parser.parse_args()

    if args.smoke:
        result = run_smoke(args.executable)
    else:
        if args.executable is None:
            parser.error("executable is required unless --smoke is set")
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="hr-") as tmp:
            result = verify(args, Path(tmp))

    text = json.dumps(result, indent=2, sort_keys=True)
    print(text)
    if args.out:
        with args.out.open("x") as f:
            f.write(text + "\n")


if __name__ == "__main__":
    main()
