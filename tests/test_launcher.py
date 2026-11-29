"""Launcher flow tests: all process operations and Steam launches are mocked.

These tests do not open process handles, load a DLL, start Steam or create a GUI.
"""

from __future__ import annotations

from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import launcher
import win_process


class InstantCancellation:
    """Event-compatible cancellation without sleeping in unit tests."""

    def __init__(self):
        self.cancelled = False
        self.waits = []

    def set(self):
        self.cancelled = True

    def is_set(self):
        return self.cancelled

    def wait(self, timeout):
        self.waits.append(timeout)
        return self.cancelled


class FakeSignals:
    def __init__(self, state="ready"):
        self.result = state
        self.entered = False

    def __enter__(self):
        self.entered = True
        return self

    def __exit__(self, *args):
        self.entered = False

    def state(self):
        return self.result


class LauncherTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.game = self.root / "library" / "steamapps" / "common" / "dota 2 beta" / "game"
        self.exe = self.game / "bin" / "win64" / "dota2.exe"
        self.exe.parent.mkdir(parents=True)
        (self.game / "dota" / "bin" / "win64").mkdir(parents=True)
        self.exe.write_bytes(b"unit test only; not executable")
        self.module_dir = self.root / "app" / "module"
        self.module_dir.mkdir(parents=True)
        self.dll = (self.module_dir / "ovr_skins.dll").resolve()
        self.dll.write_bytes(b"unit test module; never loaded")
        self.process = win_process.ProcessInfo(424242, "dota2.exe", str(self.exe))
        self.ready_modules = [win_process.ModuleInfo(name, str(self.game / name), 0x100000, 4096) for name in (
            "client.dll", "panorama.dll", "engine2.dll", "schemasystem.dll", "resourcesystem.dll", "steam_api64.dll", "v8.dll")]
        self.report = {"modules": {"client.dll": {"sha256": "unchanged"}},
                       "signatures": [{"name": "GcSend", "status": "unique", "count": 1}]}
        self.notify = Mock()
        self.cancelled = InstantCancellation()
        self.signals = FakeSignals()

    @contextmanager
    def flow(self):
        with ExitStack() as stack:
            mocks = {}
            for name, value in (("verify_module", self.dll), ("scan_game", self.report),
                                ("find_steam", self.root / "steam.exe")):
                mocks[name] = stack.enter_context(patch.object(launcher, name, return_value=value))
            for name, value in (("processes", [self.process]), ("process_path", str(self.exe)),
                                ("modules", self.ready_modules), ("load_library", None)):
                mocks[name] = stack.enter_context(patch.object(launcher.win_process, name, return_value=value))
            mocks["Popen"] = stack.enter_context(patch.object(launcher.subprocess, "Popen"))
            mocks["NativeSignals"] = stack.enter_context(patch.object(launcher, "NativeSignals", return_value=self.signals, create=True))
            stack.enter_context(patch.object(launcher, "MODULE_DIR", self.module_dir))
            stack.enter_context(patch.object(launcher.time, "monotonic", side_effect=[0, 1, 2, 3, 100]))
            yield mocks

    def call_launch(self, local=False):
        return launcher.launch_with_skins(self.game, local, self.notify, self.cancelled)

    def test_failed_first_gate_has_no_process_enumeration_launch_or_memory_effects(self):
        with self.flow() as mocks:
            mocks["scan_game"].return_value = {"modules": {}, "signatures": [{"name": "GcSend", "status": "missing", "count": 0}]}
            with self.assertRaises(ValueError):
                self.call_launch()
            for name in ("processes", "process_path", "modules", "load_library", "Popen", "NativeSignals"):
                mocks[name].assert_not_called()

    def test_failed_module_integrity_precedes_scan_and_process_access(self):
        with self.flow() as mocks:
            mocks["verify_module"].side_effect = ValueError("manifest mismatch")
            with self.assertRaises(ValueError):
                self.call_launch()
            for name in ("scan_game", "processes", "load_library", "Popen"):
                mocks[name].assert_not_called()

    def test_changed_files_on_second_scan_prevent_injection(self):
        changed = {**self.report, "modules": {"client.dll": {"sha256": "updated-by-steam"}}}
        with self.flow() as mocks:
            mocks["scan_game"].side_effect = [self.report, changed]
            with self.assertRaises(ValueError):
                self.call_launch()
            mocks["load_library"].assert_not_called()

    def test_cancel_during_second_scan_prevents_injection(self):
        calls = 0

        def scan(_game):
            nonlocal calls
            calls += 1
            if calls == 2:
                self.cancelled.set()
            return self.report

        with self.flow() as mocks:
            mocks["scan_game"].side_effect = scan
            self.call_launch()
            mocks["load_library"].assert_not_called()
            mocks["NativeSignals"].assert_not_called()

    def test_other_installation_is_rejected_before_memory_effects(self):
        with self.flow() as mocks:
            mocks["process_path"].return_value = str(self.root / "another" / "dota2.exe")
            with self.assertRaises(ValueError):
                self.call_launch()
            mocks["load_library"].assert_not_called()

    def test_existing_module_accepts_api_string_paths_without_reloading(self):
        with self.flow() as mocks:
            mocks["modules"].return_value = [*self.ready_modules,
                                             win_process.ModuleInfo(self.dll.name, str(self.dll), 0x10000, 4096)]
            self.call_launch()
            mocks["load_library"].assert_not_called()
            mocks["NativeSignals"].assert_not_called()

    def test_other_build_already_loaded_is_rejected(self):
        with self.flow() as mocks:
            other = self.root / "other" / self.dll.name
            mocks["modules"].return_value = [win_process.ModuleInfo(self.dll.name, str(other), 0x10000, 4096)]
            with self.assertRaises(ValueError):
                self.call_launch()
            mocks["load_library"].assert_not_called()

    def test_local_mode_never_attaches_to_existing_game(self):
        with self.flow() as mocks:
            with self.assertRaises(ValueError):
                self.call_launch(local=True)
            mocks["load_library"].assert_not_called()
            mocks["Popen"].assert_not_called()

    def test_new_local_game_uses_steam_applaunch_and_insecure(self):
        with self.flow() as mocks:
            mocks["processes"].side_effect = [[], [self.process]]
            self.call_launch(local=True)
            args = mocks["Popen"].call_args.args[0]
            self.assertEqual(args, [str(self.root / "steam.exe"), "-applaunch", "570", "-novid", "-insecure"])
            mocks["load_library"].assert_called_once()

    def test_waits_for_v8_and_creates_fresh_signals_before_injection(self):
        with self.flow() as mocks:
            mocks["modules"].side_effect = [[m for m in self.ready_modules if m.name != "v8.dll"], self.ready_modules]
            # One extra module readiness iteration, then signal readiness.
            with patch.object(launcher.time, "monotonic", side_effect=[0, 1, 2, 3, 4]):
                def inject(*args, **kwargs):
                    self.assertTrue(self.signals.entered)
                    self.assertEqual(mocks["modules"].call_count, 2)

                mocks["load_library"].side_effect = inject
                self.call_launch()
            self.assertEqual(Path(mocks["load_library"].call_args.kwargs["expected_exe_path"]), self.exe.resolve())

    def test_stale_ready_log_does_not_replace_current_session_signal(self):
        self.signals.result = None
        log = self.module_dir / "ovr_skins.log"
        log.write_text("READY: cosmetic hooks installed\n", encoding="utf-8")
        os.utime(log, (999.5, 999.5))
        with self.flow() as mocks, patch.object(launcher.time, "time", return_value=1000):
            with self.assertRaises(TimeoutError):
                self.call_launch()
            mocks["load_library"].assert_called_once()
            self.assertFalse(any("+" in str(call.args[0]) for call in self.notify.call_args_list))

    def test_failed_session_signal_overrides_old_success_log(self):
        self.signals.result = "failed"
        (self.module_dir / "ovr_skins.log").write_text("READY: cosmetic hooks installed\n", encoding="utf-8")
        with self.flow(), self.assertRaises(RuntimeError):
            self.call_launch()

    def test_duplicate_launcher_lock_failure_prevents_injection(self):
        with self.flow() as mocks:
            mocks["NativeSignals"].side_effect = RuntimeError("Another launcher owns the per-process lock")
            with self.assertRaises(RuntimeError):
                self.call_launch()
            mocks["load_library"].assert_not_called()

    def test_module_manifest_uses_packaged_data_and_external_module_directory(self):
        internal = self.root / "app" / "_internal"
        misc = internal / "upstream" / "src" / "Misc"
        misc.mkdir(parents=True)
        header, offsets = misc / "Patterns.h", misc / "Offsets.h"
        header.write_bytes(b"packaged patterns")
        offsets.write_bytes(b"packaged offsets")
        manifest = {"dll_sha256": launcher.sha256(self.dll), "patterns_sha256": launcher.sha256(header),
                    "offsets_sha256": launcher.sha256(offsets)}
        (self.module_dir / "module_manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
        with patch.object(launcher, "MODULE_DIR", self.module_dir), patch.object(launcher, "DATA_DIR", internal):
            self.assertEqual(launcher.verify_module(), self.dll)
            header.write_bytes(b"stale packaged patterns")
            with self.assertRaises(ValueError):
                launcher.verify_module()

    @contextmanager
    def isolated_discovery(self, steam):
        original = Path.is_file

        def fixture_file(path):
            return self.root in path.resolve().parents and original(path)

        # Do not discover the real D: installation from the fallback list.
        with patch.object(launcher, "steam_roots", return_value=[steam]), patch.object(Path, "is_file", fixture_file):
            yield

    def test_discovers_libraryfolders_vdf_and_install_name_with_spaces(self):
        steam = self.root / "Steam"
        (steam / "steamapps").mkdir(parents=True)
        library = self.game.parents[3]
        escaped = str(library).replace("\\", "\\\\")
        (steam / "steamapps" / "libraryfolders.vdf").write_text(f'"libraryfolders" {{ "1" {{ "path" "{escaped}" }} }}', encoding="utf-8")
        (library / "steamapps" / "appmanifest_570.acf").write_text('"AppState" { "installdir" "dota 2 beta" }', encoding="utf-8")
        with self.isolated_discovery(steam):
            self.assertEqual(launcher.find_game(), self.game.resolve())
        self.assertEqual(launcher.find_game(self.game.parent), self.game.resolve())

    def test_console_check_does_not_create_gui_or_start_steam(self):
        with self.flow() as mocks, patch.object(launcher, "find_game", return_value=self.game), \
                patch.object(launcher, "LOG_DIR", self.root / "logs"), patch.object(launcher.logging, "basicConfig"), \
                patch.object(launcher, "Launcher") as gui, patch.object(launcher.compatibility, "print_text"):
            self.assertEqual(launcher.main(["--check"]), 0)
            for name in ("processes", "load_library", "Popen", "verify_module"):
                mocks[name].assert_not_called()
            gui.assert_not_called()

    def test_no_autostart_option_is_forwarded_to_gui(self):
        with patch.object(launcher, "LOG_DIR", self.root / "logs"), patch.object(launcher.logging, "basicConfig"), \
                patch.object(launcher, "Launcher") as gui:
            self.assertEqual(launcher.main(["--no-autostart", "--game-root", str(self.game)]), 0)
            gui.assert_called_once_with(self.game, False, False)
            gui.return_value.mainloop.assert_called_once_with()

    def test_named_mutex_duplicate_does_not_release_another_launchers_lock(self):
        api = Mock()
        api.CreateMutexW.return_value = 100
        with patch.object(launcher.ct, "WinDLL", return_value=api), patch.object(launcher.ct, "get_last_error", return_value=183):
            signals = launcher.NativeSignals(424242)
            with self.assertRaises(RuntimeError):
                signals.__enter__()
        api.CloseHandle.assert_called_once_with(100)
        api.ReleaseMutex.assert_not_called()
        api.CreateEventW.assert_not_called()

    def test_signal_creation_failure_releases_owned_lock_and_partial_event(self):
        api = Mock()
        api.CreateMutexW.return_value = 100
        api.CreateEventW.side_effect = [200, 0]
        api.ResetEvent.return_value = True
        with patch.object(launcher.ct, "WinDLL", return_value=api), patch.object(launcher.ct, "get_last_error", return_value=0):
            signals = launcher.NativeSignals(424242)
            with self.assertRaises(OSError):
                signals.__enter__()
        self.assertEqual([call.args[0] for call in api.CloseHandle.call_args_list], [200, 100])
        api.ReleaseMutex.assert_called_once_with(100)

    def test_new_signal_session_resets_existing_named_event_states(self):
        api = Mock()
        api.CreateMutexW.return_value = 100
        api.CreateEventW.side_effect = [200, 300]
        api.ResetEvent.return_value = True
        api.WaitForSingleObject.return_value = 258  # WAIT_TIMEOUT, neither signalled
        with patch.object(launcher.ct, "WinDLL", return_value=api), patch.object(launcher.ct, "get_last_error", return_value=0):
            with launcher.NativeSignals(424242) as signals:
                self.assertIsNone(signals.state())
        self.assertEqual([call.args[0] for call in api.ResetEvent.call_args_list], [200, 300])


if __name__ == "__main__":
    unittest.main()
