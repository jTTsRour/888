#!/usr/bin/env python3
"""Check upstream byte signatures against DLL files without loading the game.

Only the optional JSON report is written. No process handles, DLL loading,
registry changes, or writes to the game installation are used.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import struct
import sys
from typing import Iterable


PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_GAME_ROOT = Path(r"D:\SteamLibrary\steamapps\common\dota 2 beta\game")
EXECUTE = 0x20000000
READ = 0x40000000
WRITE = 0x80000000
AMD64 = 0x8664
STRING = r'"(?:\\.|[^"\\])*"'
CPP_TOKEN = re.compile(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|//[^\n]*|/\*[\s\S]*?\*/')


@dataclass(frozen=True)
class Signature:
    name: str
    pattern: str
    module: str | None
    mapping: str
    source_files: tuple[str, ...] = ()
    error: str | None = None


@dataclass(frozen=True)
class Section:
    name: str
    rva: int
    virtual_size: int
    raw_offset: int
    raw_size: int
    characteristics: int


@dataclass(frozen=True)
class PEImage:
    data: bytes
    machine: int
    timestamp: int
    image_size: int
    sections: tuple[Section, ...]
    all_sections: tuple[Section, ...]


def strip_comments(text: str) -> str:
    """Preserve strings and line numbers while removing C++ comments."""
    return CPP_TOKEN.sub(
        lambda m: re.sub(r"[^\n]", " ", m.group()) if m.group().startswith(("//", "/*")) else m.group(),
        text,
    )


def parse_pattern(pattern: str) -> tuple[int | None, ...]:
    tokens = pattern.split()
    if not tokens:
        raise ValueError("Empty byte signature")
    result: list[int | None] = []
    for token in tokens:
        if token in ("?", "??"):
            result.append(None)
        elif re.fullmatch(r"[0-9A-Fa-f]{2}", token):
            result.append(int(token, 16))
        else:
            raise ValueError(f"Invalid signature byte: {token!r}")
    if all(value is None for value in result):
        raise ValueError("A signature must contain at least one fixed byte")
    return tuple(result)


def parse_signatures(header: Path, source_root: Path) -> list[Signature]:
    text = header.read_text(encoding="utf-8-sig")
    clean = strip_comments(text)
    declarations = re.compile(
        rf"\b(?:constexpr\s+)?(?:const\s+char\s*\*|auto)\s*(\w+)\s*=\s*((?:{STRING}\s*)+);"
    )
    macros = re.compile(rf"^\s*#define\s+(\w+)\s+((?:{STRING}\s*)+)$", re.MULTILINE)
    definitions: dict[str, tuple[str, int]] = {}
    for declaration in sorted([*declarations.finditer(clean), *macros.finditer(clean)], key=lambda m: m.start()):
        name = declaration.group(1)
        # The strings contain only hexadecimal bytes, spaces and wildcards;
        # JSON also decodes ordinary C++ escapes used for whitespace.
        pattern = "".join(json.loads(s.group()) for s in re.finditer(STRING, declaration.group(2)))
        parse_pattern(pattern)
        if name in definitions:
            raise ValueError(f"Duplicate signature declaration: {name}")
        definitions[name] = (pattern, declaration.start())
    if not definitions:
        raise ValueError(f"No byte signatures found in {header}")

    direct: dict[str, set[str]] = {}
    inferred: dict[str, set[str]] = {}
    users: dict[str, set[str]] = {}
    calls = re.compile(r'\bFindPattern\s*\(\s*"([\w.-]+\.dll)"\s*,\s*(?:Patterns::)?(\w+)\s*\)')
    references = re.compile(r"\bPatterns::(\w+)")
    for path in sorted(source_root.rglob("*.cpp")):
        source = strip_comments(path.read_text(encoding="utf-8-sig"))
        call_list = list(calls.finditer(source))
        reference_names = {m.group(1) for m in references.finditer(source)}
        for call in call_list:
            module, name = call.group(1).lower(), call.group(2)
            if name in definitions:
                direct.setdefault(name, set()).add(module)
                reference_names.add(name)
        # CModel.cpp passes Patterns::Name through a helper parameter to one
        # FindPattern module. Infer only when that file has a single module.
        module_names = {m.group(1).lower() for m in call_list}
        for name in reference_names & definitions.keys():
            users.setdefault(name, set()).add(path.relative_to(source_root).as_posix())
            if len(module_names) == 1:
                inferred.setdefault(name, set()).update(module_names)

    result = []
    for name, (pattern, position) in definitions.items():
        modules = direct.get(name) or inferred.get(name) or set()
        mapping = "FindPattern call" if direct.get(name) else "single-module helper in source"
        # An unused definition can still be checked using its explicitly named
        # module comment. A conflicting source mapping is never overridden.
        line = text[position:text.find("\n", position) if "\n" in text[position:] else len(text)]
        if not modules:
            comment = line.split("//", 1)[-1] if "//" in line else ""
            modules = {m.lower() for m in re.findall(r"\b([\w.-]+\.dll)\s*:", comment)}
            mapping = "header module comment"
        error = None
        if len(modules) != 1:
            error = "Module mapping missing" if not modules else f"Conflicting modules: {', '.join(sorted(modules))}"
        result.append(Signature(name, pattern, next(iter(modules)) if len(modules) == 1 else None,
                                mapping, tuple(sorted(users.get(name, ()))), error))
    return result


def parse_pe(data: bytes) -> PEImage:
    def check(offset: int, size: int, label: str) -> None:
        if offset < 0 or size < 0 or offset + size > len(data):
            raise ValueError(f"Truncated PE {label}")

    check(0, 64, "DOS header")
    if data[:2] != b"MZ":
        raise ValueError("Missing MZ signature")
    pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
    check(pe_offset, 24, "COFF header")
    if data[pe_offset:pe_offset + 4] != b"PE\0\0":
        raise ValueError("Missing PE signature")
    machine, section_count, timestamp = struct.unpack_from("<HHI", data, pe_offset + 4)
    optional_size = struct.unpack_from("<H", data, pe_offset + 20)[0]
    optional = pe_offset + 24
    check(optional, optional_size, "optional header")
    if optional_size < 60 or struct.unpack_from("<H", data, optional)[0] not in (0x10B, 0x20B):
        raise ValueError("Invalid PE optional header")
    image_size = struct.unpack_from("<I", data, optional + 56)[0]
    if image_size == 0 or image_size > 512 * 1024 * 1024:
        raise ValueError("Invalid or excessive PE image size")
    table = optional + optional_size
    if section_count == 0 or section_count > 96:
        raise ValueError("Invalid PE section count")
    check(table, section_count * 40, "section table")
    sections = []
    all_sections = []
    for index in range(section_count):
        offset = table + index * 40
        name = data[offset:offset + 8].split(b"\0", 1)[0].decode("ascii", errors="replace")
        virtual_size, rva, raw_size, raw_offset = struct.unpack_from("<IIII", data, offset + 8)
        characteristics = struct.unpack_from("<I", data, offset + 36)[0]
        extent = virtual_size or raw_size
        if rva + extent > image_size:
            raise ValueError(f"Executable section {name!r} exceeds SizeOfImage")
        if raw_size:
            check(raw_offset, raw_size, f"section {name!r}")
        if extent:
            section = Section(name, rva, extent, raw_offset, raw_size, characteristics)
            all_sections.append(section)
            if characteristics & EXECUTE:
                sections.append(section)
    if not sections:
        raise ValueError("No executable PE sections")
    # Reject overlapping virtual executable ranges so duplicate matches cannot
    # masquerade as an ambiguous signature.
    ordered = sorted(sections, key=lambda s: s.rva)
    for previous, current in zip(ordered, ordered[1:]):
        if previous.rva + previous.virtual_size > current.rva:
            raise ValueError("Overlapping executable PE sections")
    return PEImage(data, machine, timestamp, image_size, tuple(sections), tuple(all_sections))


def find_offsets(data: bytes, pattern: tuple[int | None, ...]) -> Iterable[int]:
    """Use the longest fixed run as an anchor, preserving overlapping hits."""
    best_start, best = 0, b""
    start, run = 0, bytearray()
    for index, value in enumerate((*pattern, None)):
        if value is None:
            if len(run) > len(best):
                best_start, best = start, bytes(run)
            run.clear()
        else:
            if not run:
                start = index
            run.append(value)
    if not best:
        raise ValueError("No fixed bytes in signature")
    fixed = tuple((i, value) for i, value in enumerate(pattern) if value is not None)
    cursor = 0
    while True:
        anchor = data.find(best, cursor)
        if anchor < 0:
            return
        cursor = anchor + 1
        offset = anchor - best_start
        if offset >= 0 and offset + len(pattern) <= len(data) and all(data[offset + i] == value for i, value in fixed):
            yield offset


def scan_image(image: PEImage, pattern: str) -> list[dict]:
    parsed = parse_pattern(pattern)
    matches = []
    for section in image.sections:
        initialized_size = min(section.raw_size, section.virtual_size)
        content = image.data[section.raw_offset:section.raw_offset + initialized_size]
        # The loader zero-fills a virtual tail. Model that tail locally, without
        # loading the DLL, to match the runtime executable-section search range.
        content += b"\0" * (section.virtual_size - initialized_size)
        for offset in find_offsets(content, parsed):
            rva = section.rva + offset
            matches.append({"rva": rva, "rva_hex": f"0x{rva:X}", "section": section.name,
                            "file_offset": section.raw_offset + offset if offset < initialized_size else None})
    return matches


def ui_engine_reference(image: PEImage, matches: list[dict]) -> dict | None:
    """Diagnose the upstream's exact MOV RCX,[RIP+disp32] reference.

    Many call sites may refer to one global. This is evidence about a reference,
    not validation of the live pointer, instance layout or function interface.
    The raw signature status deliberately remains unchanged.
    """
    if not matches:
        return None
    targets = set()
    for match in matches:
        offset = match["file_offset"]
        if offset is None or offset + 7 > len(image.data) or image.data[offset:offset + 3] != b"\x48\x8B\x0D":
            return None
        displacement = struct.unpack_from("<i", image.data, offset + 3)[0]
        target = match["rva"] + 7 + displacement
        if not 0 <= target < image.image_size:
            return None
        targets.add(target)
    slots = []
    for target in sorted(targets):
        owners = [s for s in image.all_sections if s.rva <= target and target + 8 <= s.rva + s.virtual_size]
        owner = owners[0] if len(owners) == 1 else None
        valid = bool(owner and owner.characteristics & READ and owner.characteristics & WRITE
                     and not owner.characteristics & EXECUTE and target % 8 == 0)
        slots.append({"rva": target, "rva_hex": f"0x{target:X}", "section": owner.name if owner else None,
                      "valid_writable_data_pointer_slot": valid,
                      "storage": ("file-backed" if target + 8 <= owner.rva + owner.raw_size else "zero-filled") if owner else None})
    return {"instruction": "MOV RCX, qword ptr [RIP+disp32]", "instruction_size": 7,
            "displacement_offset": 3, "reference_count": len(matches), "unique_target_count": len(targets),
            "target_rvas": sorted(targets), "target_rvas_hex": [f"0x{target:X}" for target in sorted(targets)],
            "target_storage": slots,
            "valid_global_pointer_storage": all(slot["valid_writable_data_pointer_slot"] for slot in slots),
            "live_pointer_and_layout_verified": False}


def evaluate_for_launch(report: dict) -> list[str]:
    """Return signature blockers; this never validates live layouts/interfaces.

    The removed no-op frame-stage hook is the only ignored signature. UIEngine
    may have several identical MOV references to one aligned global pointer
    slot in writable non-executable PE data. Every other signature needs one hit.
    """
    signatures = report.get("signatures", [])
    if not signatures:
        return ["No signatures were checked"]
    reasons = []
    for signature in signatures:
        name = signature.get("name", "<unnamed>")
        if name == "FrameStageNotify" and report.get("frame_stage_hook_installed") is False:
            continue
        if name == "UIEngine" and signature.get("module") == "panorama.dll":
            reference = signature.get("rip_relative_reference", {})
            if (signature.get("count", 0) > 0 and reference.get("reference_count") == signature.get("count")
                    and reference.get("unique_target_count") == 1 and reference.get("valid_global_pointer_storage") is True):
                continue
        elif name != "UIEngine" and signature.get("status") == "unique" and signature.get("count") == 1:
            continue
        detail = signature.get("error") or f"{signature.get('count', 0)} byte matches ({signature.get('status', 'unknown')})"
        reasons.append(f"{name}: {detail}")
    return reasons


def normalize_game_root(root: Path) -> Path:
    root = root.expanduser().resolve()
    return (root / "game").resolve() if (root / "game" / "dota").is_dir() else root


def module_candidates(root: Path, module: str) -> list[Path]:
    if not re.fullmatch(r"[\w.-]+\.dll", module, re.IGNORECASE):
        raise ValueError(f"Invalid module filename: {module!r}")
    return [path.resolve() for path in (root / "dota" / "bin" / "win64" / module,
                                       root / "bin" / "win64" / module,
                                       root / "core" / "bin" / "win64" / module) if path.is_file()]


def make_report(game_root: Path, source_root: Path, header: Path) -> dict:
    game_root = normalize_game_root(game_root)
    signatures = parse_signatures(header, source_root)
    modules: dict[str, dict] = {}
    images: dict[str, PEImage] = {}
    for module in sorted({s.module for s in signatures if s.module}):
        candidates = module_candidates(game_root, module)
        info = {"module": module, "path": str(candidates[0]) if len(candidates) == 1 else None,
                "candidates": [str(p) for p in candidates]}
        try:
            if len(candidates) != 1:
                raise ValueError("Module not found" if not candidates else "Multiple DLL candidates; resolution is ambiguous")
            data = candidates[0].read_bytes()
            image = parse_pe(data)
            info.update({"sha256": hashlib.sha256(data).hexdigest(), "file_size": len(data),
                         "machine": f"0x{image.machine:04X}", "pe_timestamp": image.timestamp,
                         "image_size": image.image_size,
                         "executable_sections": [{"name": s.name, "rva": s.rva, "virtual_size": s.virtual_size,
                                                   "raw_offset": s.raw_offset, "raw_size": s.raw_size} for s in image.sections]})
            if image.machine != AMD64:
                raise ValueError("Dota 2 native module requires an AMD64 (x64) PE")
            images[module] = image
        except (OSError, ValueError) as error:
            info["error"] = str(error)
        modules[module] = info

    results = []
    for signature in signatures:
        result = {"name": signature.name, "pattern": signature.pattern, "module": signature.module,
                  "module_path": modules.get(signature.module, {}).get("path"), "mapping": signature.mapping,
                  "source_files": list(signature.source_files), "count": 0, "unique_rva": None,
                  "unique_rva_hex": None, "matches": []}
        error = signature.error or modules.get(signature.module, {}).get("error")
        if error:
            result.update(status="error", error=error)
        else:
            matches = scan_image(images[signature.module], signature.pattern)
            result.update(count=len(matches), matches=matches,
                          status="unique" if len(matches) == 1 else "missing" if not matches else "ambiguous")
            if len(matches) == 1:
                result.update(unique_rva=matches[0]["rva"], unique_rva_hex=matches[0]["rva_hex"])
            if signature.name == "UIEngine":
                reference = ui_engine_reference(images[signature.module], matches)
                if reference:
                    result["rip_relative_reference"] = reference
        results.append(result)
    summary = {status: sum(r["status"] == status for r in results) for status in ("unique", "missing", "ambiguous", "error")}
    summary.update(total=len(results), all_signatures_unique=summary["unique"] == len(results))
    hooks = source_root / "Hooks" / "Hooks.cpp"
    frame_stage_installed = None
    if hooks.is_file():
        frame_stage_installed = bool(re.search(r"\bFrameStageNotifyHook\s*::\s*Install\s*\(",
                                              strip_comments(hooks.read_text(encoding="utf-8-sig"))))
    report = {"schema_version": 1, "generated_at_utc": datetime.now(timezone.utc).isoformat(),
            "game_root": str(game_root), "source_root": str(source_root.resolve()), "patterns_file": str(header.resolve()),
            "patterns_sha256": hashlib.sha256(header.read_bytes()).hexdigest(), "read_only_game_scan": True,
            "frame_stage_hook_installed": frame_stage_installed,
            "offsets_and_interfaces_verified": False,
            "limitations": ["Unique byte matches do not verify function semantics, instruction boundaries, layouts, vtable indices or interfaces.",
                            "DLLs are read from disk, never loaded. No runtime behavior or anti-cheat compatibility is verified.",
                            "Only executable PE sections are searched, with loader-style zero-filled virtual tails."],
            "summary": summary, "modules": modules, "signatures": results}
    report["blocking_reasons"] = evaluate_for_launch(report)
    report["launch_pattern_check_passed"] = not report["blocking_reasons"]
    return report


def print_text(report: dict, stream=sys.stdout) -> None:
    print(f"Read-only signature scan: {report['game_root']}", file=stream)
    for result in report["signatures"]:
        detail = result["unique_rva_hex"] or result.get("error") or f"{result['count']} matches"
        print(f"{result['status'].upper():9} {result['name']:28} {result['module'] or '?':14} {detail}", file=stream)
        print(f"          {result['module_path'] or '(module unresolved)'}", file=stream)
        if "rip_relative_reference" in result:
            reference = result["rip_relative_reference"]
            print(f"          RIP targets: {', '.join(reference['target_rvas_hex'])}; "
                  "live global pointer and object layout unverified", file=stream)
    summary = report["summary"]
    print(f"Total {summary['total']}: {summary['unique']} unique, {summary['missing']} missing, "
          f"{summary['ambiguous']} ambiguous, {summary['error']} errors.", file=stream)
    print(f"Launch signature gate: {'PASS' if report['launch_pattern_check_passed'] else 'BLOCKED'}.", file=stream)
    if report.get("frame_stage_hook_installed") is False:
        print("FrameStageNotify is excluded from the launch gate: its obsolete no-op hook is not installed.", file=stream)
    for reason in report["blocking_reasons"]:
        print(f"  Blocker: {reason}", file=stream)
    print("Offsets, vtable indices, interfaces and in-game behavior remain unverified.", file=stream)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--game-root", type=Path, default=DEFAULT_GAME_ROOT, help="Dota installation's game directory (or its parent)")
    parser.add_argument("--source-root", type=Path, default=PROJECT_ROOT / "upstream" / "src")
    parser.add_argument("--patterns", type=Path, help="Override Patterns.h; defaults to SOURCE_ROOT/Misc/Patterns.h")
    parser.add_argument("--output", type=Path, help="Write a JSON report outside the game directory")
    parser.add_argument("--json", action="store_true", help="Print JSON to stdout and the text summary to stderr")
    args = parser.parse_args(argv)
    try:
        game_root = normalize_game_root(args.game_root)
        if not game_root.is_dir():
            raise ValueError(f"Game directory does not exist: {game_root}")
        output = args.output.expanduser().resolve() if args.output else None
        if output and (output == game_root or game_root in output.parents):
            raise ValueError("The JSON report must be outside the game installation")
        header = args.patterns or args.source_root / "Misc" / "Patterns.h"
        report = make_report(game_root, args.source_root, header)
        encoded = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
        if output:
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(encoded, encoding="utf-8")
        print_text(report, sys.stderr if args.json else sys.stdout)
        if args.json:
            print(encoded, end="")
        elif output:
            print(f"JSON report: {output}")
        return 0 if report["launch_pattern_check_passed"] else 1
    except (OSError, ValueError, json.JSONDecodeError) as error:
        print(f"Compatibility scan error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
