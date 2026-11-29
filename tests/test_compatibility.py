"""Meaningful parser/PE boundary tests; no live game or process access."""

from pathlib import Path
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import check_compatibility as checker


def pe_fixture(code=b"\xAA\x11\xBB", data=b"\xAA\x22\xBB", virtual_size=None):
    blob = bytearray(0x600)
    blob[:2] = b"MZ"
    struct.pack_into("<I", blob, 0x3C, 0x80)
    blob[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHI", blob, 0x84, 0x8664, 2, 123)
    struct.pack_into("<H", blob, 0x94, 0xF0)
    struct.pack_into("<H", blob, 0x98, 0x20B)
    struct.pack_into("<I", blob, 0x98 + 56, 0x4000)
    for index, (name, rva, raw, content, characteristics) in enumerate((
        (b".text", 0x1000, 0x200, code, 0x60000020),
        (b".data", 0x2000, 0x400, data, 0xC0000040),
    )):
        at = 0x188 + index * 40
        blob[at:at + len(name)] = name
        size = virtual_size if index == 0 and virtual_size is not None else len(content)
        struct.pack_into("<IIII", blob, at + 8, size, rva, len(content), raw)
        struct.pack_into("<I", blob, at + 36, characteristics)
        blob[raw:raw + len(content)] = content
    return bytes(blob)


class CompatibilityTests(unittest.TestCase):
    def test_executable_sections_only_and_rva(self):
        image = checker.parse_pe(pe_fixture())
        matches = checker.scan_image(image, "AA ?? BB")
        self.assertEqual([(m["rva"], m["file_offset"], m["section"]) for m in matches], [(0x1000, 0x200, ".text")])

    def test_overlapping_hits_are_not_reported_unique(self):
        image = checker.parse_pe(pe_fixture(code=b"\xAA\xAA\xAA"))
        self.assertEqual([m["rva"] for m in checker.scan_image(image, "AA AA")], [0x1000, 0x1001])

    def test_virtual_size_excludes_file_alignment_padding(self):
        image = checker.parse_pe(pe_fixture(code=b"\xCC\xAA\x11\xBB", virtual_size=1))
        self.assertEqual(checker.scan_image(image, "AA ? BB"), [])

    def test_zero_filled_virtual_tail_without_loading_dll(self):
        image = checker.parse_pe(pe_fixture(code=b"\xAA", virtual_size=3))
        matches = checker.scan_image(image, "AA 00 00")
        self.assertEqual(matches[0]["rva"], 0x1000)
        tail = checker.scan_image(image, "00 00")
        self.assertIsNone(tail[0]["file_offset"])

    def test_truncated_and_invalid_images_fail_closed(self):
        for blob in (b"MZ", b"X" * 100, pe_fixture()[:0x201]):
            with self.subTest(length=len(blob)), self.assertRaises(ValueError):
                checker.parse_pe(blob)

    def test_invalid_signatures_are_rejected(self):
        for pattern in ("", "?? ?", "AA QZ", "A?"):
            with self.subTest(pattern=pattern), self.assertRaises(ValueError):
                checker.parse_pattern(pattern)

    def test_rip_references_share_a_target_without_claiming_runtime_validity(self):
        code = bytearray(b"\x48\x8B\x0D\0\0\0\0\xCC\x48\x8B\x0D\0\0\0\0")
        struct.pack_into("<i", code, 3, 0x2000 - (0x1000 + 7))
        struct.pack_into("<i", code, 11, 0x2000 - (0x1008 + 7))
        image = checker.parse_pe(pe_fixture(code=bytes(code), data=b"\0" * 8))
        matches = checker.scan_image(image, "48 8B 0D ? ? ? ?")
        reference = checker.ui_engine_reference(image, matches)
        self.assertEqual(len(matches), 2)
        self.assertEqual(reference["target_rvas"], [0x2000])
        self.assertFalse(reference["live_pointer_and_layout_verified"])
        self.assertTrue(reference["valid_global_pointer_storage"])

    def test_launch_gate_accepts_only_same_data_global_for_ambiguous_ui_engine(self):
        signature = {"name": "UIEngine", "module": "panorama.dll", "status": "ambiguous", "count": 2,
                     "rip_relative_reference": {"reference_count": 2, "unique_target_count": 1,
                                                "valid_global_pointer_storage": True}}
        self.assertEqual(checker.evaluate_for_launch({"signatures": [signature]}), [])
        signature["rip_relative_reference"]["unique_target_count"] = 2
        self.assertEqual(len(checker.evaluate_for_launch({"signatures": [signature]})), 1)
        signature["rip_relative_reference"]["unique_target_count"] = 1
        signature["rip_relative_reference"]["valid_global_pointer_storage"] = False
        self.assertEqual(len(checker.evaluate_for_launch({"signatures": [signature]})), 1)
        signature.update(status="unique", count=1)
        self.assertEqual(len(checker.evaluate_for_launch({"signatures": [signature]})), 1)

    def test_launch_gate_ignores_frame_stage_only_when_removed_from_install(self):
        report = {"signatures": [{"name": "FrameStageNotify", "status": "missing", "count": 0}]}
        self.assertEqual(len(checker.evaluate_for_launch(report)), 1)
        report["frame_stage_hook_installed"] = False
        self.assertEqual(checker.evaluate_for_launch(report), [])
        report["signatures"].append({"name": "Other", "status": "missing", "count": 0})
        self.assertEqual(len(checker.evaluate_for_launch(report)), 1)

    def test_cpp_module_mapping_direct_helper_macro_and_comments(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            header = root / "Patterns.h"
            header.write_text('''namespace Patterns {
inline constexpr const char* Direct = "AA ? BB"; // wrong.dll: source wins
inline constexpr const char* ViaHelper = "CC DD";
#define MACRO "11 22"
inline constexpr const char* Unused = "33 44"; // panorama.dll: unused
}
''', encoding="utf-8")
            (root / "direct.cpp").write_text('''// FindPattern("false.dll", Patterns::Direct)
auto p = Memory::FindPattern("client.dll", Patterns::Direct);
auto q = Memory::FindPattern("client.dll", MACRO);
''', encoding="utf-8")
            (root / "helper.cpp").write_text('''auto Resolve(const char* Pattern) {
return Memory::FindPattern("client.dll", Pattern); }
auto p = Resolve(Patterns::ViaHelper);
''', encoding="utf-8")
            signatures = {s.name: s for s in checker.parse_signatures(header, root)}
            self.assertEqual({n: s.module for n, s in signatures.items()},
                             {"Direct": "client.dll", "ViaHelper": "client.dll", "MACRO": "client.dll", "Unused": "panorama.dll"})
            self.assertTrue(all(s.error is None for s in signatures.values()))

    def test_report_blocks_missing_and_ambiguous_signatures(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            src, game = root / "src", root / "game"
            src.mkdir()
            dll_dir = game / "dota" / "bin" / "win64"
            dll_dir.mkdir(parents=True)
            (dll_dir / "client.dll").write_bytes(pe_fixture(code=b"\xAA\xAA\xCC"))
            header = src / "Patterns.h"
            header.write_text('''constexpr const char* Twice = "AA"; // client.dll:
constexpr const char* Absent = "BB"; // client.dll:
''', encoding="utf-8")
            report = checker.make_report(game, src, header)
            self.assertEqual(report["summary"]["ambiguous"], 1)
            self.assertEqual(report["summary"]["missing"], 1)
            self.assertFalse(report["summary"]["all_signatures_unique"])
            self.assertFalse(report["offsets_and_interfaces_verified"])


if __name__ == "__main__":
    unittest.main()
