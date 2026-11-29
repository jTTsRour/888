"""Fetch a pinned, mutually consistent Dota protocol snapshot for stock protoc."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
DEST = ROOT / "vendor" / "protos"


def fetch(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "DotaCosmeticLauncher-source-build"})
    with urllib.request.urlopen(request, timeout=45) as response:
        data = response.read(16 * 1024 * 1024 + 1)
    if len(data) > 16 * 1024 * 1024:
        raise ValueError("Unexpectedly large protocol response")
    return data


def prepare(text: str) -> str:
    # Valve's code generator has private annotations. They do not affect the wire format.
    text = re.sub(r'^\s*option additional_includes\s*=\s*"[^"]*";\s*$', "", text, flags=re.M)

    def options(match: re.Match[str]) -> str:
        values = [value for value in match[1].split(",")
                  if not re.match(r"\s*(boxed_type|synthetic_default)\s*=", value)]
        return "[" + ",".join(values) + "]" if values else ""

    text = re.sub(r"\[([^\]\r\n]*)\]", options, text)
    if not re.search(r'^\s*syntax\s*=', text, re.M):
        text = 'syntax = "proto2";\n' + text
    return text


def main() -> None:
    DEST.mkdir(parents=True, exist_ok=True)
    lock_path = DEST / "revision.txt"
    revision = lock_path.read_text().strip() if lock_path.exists() else json.loads(
        fetch("https://api.github.com/repos/SteamDatabase/Protobufs/commits/master"))["sha"]
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("Invalid protocol revision")
    lock_path.write_text(revision + "\n", encoding="ascii")
    pending = ["base_gcmessages.proto", "dota_usermessages.proto", "econ_gcmessages.proto",
               "gcsdk_gcmessages.proto", "netmessages.proto", "steammessages.proto", "usermessages.proto"]
    hashes: dict[str, str] = {}
    while pending:
        name = pending.pop()
        if name in hashes or name.startswith("google/"):
            continue
        path = PurePosixPath(name)
        if path.is_absolute() or ".." in path.parts or "\\" in name or ":" in name:
            raise ValueError("Invalid protocol import")
        raw_dir = DEST / "original"
        original = raw_dir.joinpath(*path.parts)
        data = original.read_bytes() if original.exists() else fetch(
            f"https://raw.githubusercontent.com/SteamDatabase/Protobufs/{revision}/dota2/{name}")
        hashes[name] = hashlib.sha256(data).hexdigest()
        original.parent.mkdir(parents=True, exist_ok=True)
        original.write_bytes(data)
        text = data.decode("utf-8-sig")
        pending.extend(re.findall(r'import\s+(?:(?:public|weak)\s+)?"([^"]+)"', text))
        output = DEST.joinpath(*path.parts)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(prepare(text), encoding="utf-8", newline="\n")
    (DEST / "manifest.json").write_text(json.dumps({"revision": revision, "sha256": hashes}, indent=2) + "\n")
    print(f"Prepared {len(hashes)} protocol files at {revision}")


if __name__ == "__main__":
    main()
