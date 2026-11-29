"""Build the native cosmetic module with MSVC, without installing system tools."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]


def build_environment() -> dict[str, str]:
    env = dict(os.environ)
    portable = ROOT / ".tools" / "msvc"
    if (portable / "setup_x64.bat").is_file():
        tool_roots = list((portable / "VC" / "Tools" / "MSVC").iterdir())
        sdk_roots = list((portable / "Windows Kits" / "10" / "Include").iterdir())
        if len(tool_roots) != 1 or len(sdk_roots) != 1:
            raise RuntimeError("Portable toolchain version is ambiguous")
        tools = tool_roots[0]
        sdk = portable / "Windows Kits" / "10"
        version = sdk_roots[0].name
        env["PATH"] = os.pathsep.join([str(tools / "bin" / "Hostx64" / "x64"),
            str(sdk / "bin" / version / "x64"), str(sdk / "bin" / version / "x64" / "ucrt"),
            env.get("PATH", os.defpath)])
        env["INCLUDE"] = os.pathsep.join([str(tools / "include"), *[
            str(sdk / "Include" / version / name) for name in ("ucrt", "shared", "um", "winrt", "cppwinrt")]])
        env["LIB"] = os.pathsep.join([str(tools / "lib" / "x64"), *[
            str(sdk / "Lib" / version / name / "x64") for name in ("ucrt", "um")]])
    env["PATH"] = os.pathsep.join([
        str(ROOT / ".tools" / "python" / "cmake" / "data" / "bin"),
        str(ROOT / ".tools" / "python" / "bin"),
        env.get("PATH", os.defpath)])
    return env


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", default="ovr_skins")
    parser.add_argument("--parallel", default="4")
    args = parser.parse_args()
    env = build_environment()
    cmake = shutil.which("cmake", path=env["PATH"])
    ninja = shutil.which("ninja", path=env["PATH"])
    if not cmake or not ninja or not shutil.which("cl", path=env["PATH"]):
        raise SystemExit("MSVC x64, CMake and Ninja are required. See README_BUILD.md.")
    if not (ROOT / "vendor" / "protos" / "manifest.json").is_file():
        subprocess.run([sys.executable, str(ROOT / "scripts" / "fetch_protocols.py")], check=True)
    commands = [
        [cmake, "-S", str(ROOT), "-B", str(ROOT / "build"), "-G", "Ninja",
         "-DCMAKE_BUILD_TYPE=Release", "-DCMAKE_C_COMPILER=cl", "-DCMAKE_CXX_COMPILER=cl",
         f"-DCMAKE_MAKE_PROGRAM={ninja}"],
        [cmake, "--build", str(ROOT / "build"), "--target", args.target,
         "--parallel", args.parallel],
    ]
    for command in commands:
        subprocess.run(command, cwd=ROOT, env=env, check=True, stderr=subprocess.STDOUT)
    if args.target == "ovr_skins":
        destination = ROOT / "module"
        destination.mkdir(exist_ok=True)
        dll = destination / "ovr_skins.dll"
        shutil.copy2(ROOT / "build" / "package" / dll.name, dll)
        def digest(path: Path) -> str:
            return hashlib.sha256(path.read_bytes()).hexdigest()
        manifest = {
            "schema_version": 1,
            "dll_sha256": digest(dll),
            "patterns_sha256": digest(ROOT / "upstream" / "src" / "Misc" / "Patterns.h"),
            "offsets_sha256": digest(ROOT / "upstream" / "src" / "Misc" / "Offsets.h"),
            "source": json.loads((ROOT / "SOURCE_PROVENANCE.json").read_text()),
            "protocol_revision": (ROOT / "vendor" / "protos" / "revision.txt").read_text().strip(),
        }
        (destination / "module_manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        print(f"Native module staged: {dll}")


if __name__ == "__main__":
    main()
