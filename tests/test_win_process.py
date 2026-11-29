"""Process helper tests. No test attaches to Dota or loads a DLL in a game."""

import ctypes as ct
from ctypes import wintypes as wt
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

import win_process as wp


def output_value(pointer, kind, value):
    ct.cast(pointer, ct.POINTER(kind)).contents.value = value


class FakeKernel:
    """The observable Win32 boundary, including ownership of remote arguments."""

    def __init__(self):
        self.closed = []
        self.freed = []
        self.allocations = []
        self.writes = []
        self.wait_status = wp.WAIT_OBJECT_0
        self.thread_exit_code = 0
        self.thread_created = True
        self.write_ok = True
        self.partial_write = False
        self.target_path = r"C:\Games\Dota\dota2.exe"
        self.open_access = None

    def OpenProcess(self, access, inherit, pid):
        self.open_access = access
        return 101

    def QueryFullProcessImageNameW(self, handle, flags, buffer, length):
        buffer.value = self.target_path
        output_value(length, wt.DWORD, len(self.target_path))
        return True

    def CloseHandle(self, handle):
        self.closed.append(handle)
        return True

    def VirtualAllocEx(self, process, address, size, mode, protection):
        self.allocations.append((size, mode, protection))
        return 0x200000000

    def WriteProcessMemory(self, process, address, buffer, size, written):
        self.writes.append(ct.string_at(buffer, size))
        output_value(written, ct.c_size_t, size - 2 if self.partial_write else size)
        return self.write_ok

    def CreateRemoteThread(self, process, security, stack, start, parameter, flags, thread_id):
        self.thread_parameters = (start, parameter, flags)
        output_value(thread_id, wt.DWORD, 202)
        return 202 if self.thread_created else 0

    def WaitForSingleObject(self, handle, timeout):
        return self.wait_status

    def GetExitCodeThread(self, handle, output):
        output_value(output, wt.DWORD, self.thread_exit_code)
        return True

    def VirtualFreeEx(self, process, address, size, mode):
        self.freed.append((address, size, mode))
        return True


class LoadLibraryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.dll = Path(self.temp.name) / "Пример DLL.dll"
        pe = bytearray(88)
        pe[:2] = b"MZ"
        struct.pack_into("<I", pe, 0x3C, 64)
        pe[64:68] = b"PE\0\0"
        struct.pack_into("<H", pe, 68, wp.IMAGE_FILE_MACHINE_AMD64)
        struct.pack_into("<H", pe, 86, 0x2000)
        self.dll.write_bytes(pe)
        self.kernel = FakeKernel()
        self.module = wp.ModuleInfo(self.dll.name, str(self.dll), 0x400000000, 8192)
        self.module_lookup = patch.object(wp, "_loaded_module", side_effect=[None, self.module]).start()
        self.addCleanup(patch.stopall)
        patch.object(wp, "_kernel32", return_value=self.kernel).start()
        patch.object(wp, "_ensure_amd64").start()
        patch.object(wp, "_remote_load_library_address", return_value=0x700001000).start()

    def test_success_verifies_module_despite_zero_truncated_exit_code(self):
        loaded = wp.load_library(123, self.dll)
        self.assertEqual(loaded, self.module)
        self.assertEqual(self.kernel.writes, [(str(self.dll) + "\0").encode("utf-16-le")])
        self.assertEqual(self.kernel.freed, [(0x200000000, 0, wp.MEM_RELEASE)])
        self.assertCountEqual(self.kernel.closed, [101, 202])
        self.assertEqual(self.kernel.open_access, wp.PROCESS_INJECTION_ACCESS)
        self.assertEqual(self.kernel.thread_parameters, (0x700001000, 0x200000000, 0))

    def test_timeout_retains_argument_until_process_exits(self):
        self.kernel.wait_status = wp.WAIT_TIMEOUT
        with self.assertRaises(wp.InjectionTimeoutError) as error:
            wp.load_library(123, self.dll, timeout_ms=10)
        self.assertEqual(error.exception.remote_memory_address, 0x200000000)
        self.assertEqual(self.kernel.freed, [])
        self.assertCountEqual(self.kernel.closed, [101, 202])
        self.assertEqual(self.module_lookup.call_count, 1)

    def test_failed_wait_does_not_free_live_argument(self):
        self.kernel.wait_status = wp.WAIT_FAILED
        with self.assertRaises(wp.WinProcessError):
            wp.load_library(123, self.dll)
        self.assertEqual(self.kernel.freed, [])
        self.assertCountEqual(self.kernel.closed, [101, 202])

    def test_failed_write_releases_allocation_and_process_handle(self):
        self.kernel.write_ok = False
        with self.assertRaises(wp.WinProcessError):
            wp.load_library(123, self.dll)
        self.assertEqual(len(self.kernel.freed), 1)
        self.assertEqual(self.kernel.closed, [101])

    def test_partial_write_never_starts_remote_thread(self):
        self.kernel.partial_write = True
        with self.assertRaisesRegex(RuntimeError, "incomplete"):
            wp.load_library(123, self.dll)
        self.assertFalse(hasattr(self.kernel, "thread_parameters"))
        self.assertEqual(len(self.kernel.freed), 1)
        self.assertEqual(self.kernel.closed, [101])

    def test_thread_creation_failure_releases_argument(self):
        self.kernel.thread_created = False
        with self.assertRaises(wp.WinProcessError):
            wp.load_library(123, self.dll)
        self.assertEqual(len(self.kernel.freed), 1)
        self.assertEqual(self.kernel.closed, [101])

    def test_nonzero_thread_result_is_not_proof_of_load(self):
        self.kernel.thread_exit_code = 0x12345678
        self.module_lookup.side_effect = [None, None]
        with self.assertRaisesRegex(RuntimeError, "not present"):
            wp.load_library(123, self.dll)
        self.assertEqual(len(self.kernel.freed), 1)
        self.assertCountEqual(self.kernel.closed, [101, 202])

    def test_already_loaded_does_not_increment_dll_reference_count(self):
        self.module_lookup.side_effect = [self.module]
        self.assertEqual(wp.load_library(123, self.dll), self.module)
        self.assertEqual(self.kernel.allocations, [])
        self.assertEqual(self.kernel.closed, [101])

    def test_wrong_process_is_rejected_before_any_write(self):
        self.kernel.target_path = r"C:\Windows\explorer.exe"
        with self.assertRaisesRegex(ValueError, "Refusing target"):
            wp.load_library(123, self.dll)
        self.assertEqual(self.kernel.allocations, [])
        self.assertEqual(self.kernel.closed, [101])

    def test_expected_path_rejects_same_named_other_installation_before_mutation(self):
        with self.assertRaisesRegex(ValueError, "Refusing executable path"):
            wp.load_library(123, self.dll, expected_exe_path=r"C:\OtherInstallation\dota2.exe")
        self.assertEqual(self.kernel.allocations, [])
        self.assertEqual(self.kernel.writes, [])
        self.assertFalse(hasattr(self.kernel, "thread_parameters"))
        self.assertEqual(self.kernel.closed, [101])
        self.module_lookup.assert_not_called()

    def test_expected_path_accepts_case_and_dot_segment_equivalence(self):
        loaded = wp.load_library(123, self.dll,
                                 expected_exe_path=r"c:\games\dota\..\DOTA\DOTA2.EXE")
        self.assertEqual(loaded, self.module)

    def test_explicit_fixture_name_is_accepted(self):
        self.kernel.target_path = r"C:\Tests\launcher_fixture.exe"
        self.assertEqual(wp.load_library(123, self.dll, allow_process_name="launcher_fixture.exe"), self.module)

    def test_override_cannot_target_an_ordinary_application(self):
        with self.assertRaisesRegex(ValueError, "test target"):
            wp.load_library(123, self.dll, allow_process_name="explorer.exe")
        self.assertEqual(self.kernel.closed, [])

    def test_x86_dll_is_rejected_without_opening_target(self):
        image = bytearray(self.dll.read_bytes())
        struct.pack_into("<H", image, 68, 0x014C)
        self.dll.write_bytes(image)
        with self.assertRaisesRegex(ValueError, "AMD64"):
            wp.load_library(123, self.dll)
        self.assertEqual(self.kernel.closed, [])

    def test_invalid_inputs_are_rejected_without_any_api_operation(self):
        for pid in (0, -1, True, 1 << 32, "123"):
            with self.subTest(pid=pid), self.assertRaises(ValueError):
                wp.load_library(pid, self.dll)
        for timeout in (0, -1, True, 0xFFFFFFFF, "10"):
            with self.subTest(timeout=timeout), self.assertRaises(ValueError):
                wp.load_library(123, self.dll, timeout_ms=timeout)
        self.assertEqual(self.kernel.closed, [])


class EnumerationTests(unittest.TestCase):
    def test_snapshot_retries_transient_bad_length_without_leaking_handles(self):
        class SnapshotKernel:
            calls = 0

            def CreateToolhelp32Snapshot(self, flags, pid):
                self.calls += 1
                ct.set_last_error(wp.ERROR_BAD_LENGTH)
                return wp.INVALID_HANDLE_VALUE if self.calls < 3 else 55

        api = SnapshotKernel()
        with patch.object(wp, "_kernel32", return_value=api), patch.object(wp.time, "sleep"):
            self.assertEqual(wp._snapshot(wp.TH32CS_SNAPMODULE, 123), 55)
        self.assertEqual(api.calls, 3)

    @unittest.skipUnless(os.name == "nt", "Windows process APIs")
    def test_read_only_enumeration_of_test_runner(self):
        pid = os.getpid()
        self.assertTrue(Path(wp.process_path(pid)).is_file())
        own_modules = wp.modules(pid)
        self.assertTrue(any(module.name.casefold() == "kernel32.dll" for module in own_modules))
        self.assertTrue(all(module.base > 0 and module.size > 0 for module in own_modules))
        name = Path(wp.process_path(pid)).name
        self.assertIn(pid, [process.pid for process in wp.processes(name)])


class RemoteLoaderAddressTests(unittest.TestCase):
    def test_forwarded_export_uses_actual_owner_and_remote_base(self):
        class AddressKernel:
            def GetModuleHandleW(self, name):
                return 0x10000000

            def GetProcAddress(self, module, name):
                return 0x20001234

            def GetModuleHandleExW(self, flags, address, owner):
                self.flags = flags
                output_value(owner, wt.HMODULE, 0x20000000)
                return True

            def GetModuleFileNameW(self, owner, buffer, size):
                buffer.value = r"C:\Windows\System32\KernelBase.dll"
                return len(buffer.value)

        api = AddressKernel()
        remote = wp.ModuleInfo("KERNELBASE.dll", r"C:\Windows\System32\KernelBase.dll", 0x700000000, 0x100000)
        with patch.object(wp, "_kernel32", return_value=api), patch.object(wp, "modules", return_value=[remote]):
            self.assertEqual(wp._remote_load_library_address(123), 0x700001234)
        self.assertEqual(api.flags, 0x6)


@unittest.skipUnless(os.name == "nt" and os.environ.get("DOTA_LAUNCHER_NATIVE_TESTS") == "1",
                     "Opt in with DOTA_LAUNCHER_NATIVE_TESTS=1; builds and starts only an idle test fixture")
class NativeLoaderIntegrationTests(unittest.TestCase):
    def test_normal_windows_loader_and_idempotence_in_owned_fixture(self):
        from scripts.build_module import build_environment

        root = Path(__file__).resolve().parents[1]
        build = root / "build" / "fixture"
        build.mkdir(parents=True, exist_ok=True)
        env = build_environment()
        compiler = shutil.which("cl.exe", path=env["PATH"])
        self.assertIsNotNone(compiler, "MSVC compiler was not found")
        executable = build / "loader_fixture.exe"
        library = build / "fixture_library.dll"
        for source, target, extra in (
            ("native_loader_fixture.cpp", executable, []),
            ("native_library_fixture.cpp", library, ["/LD"]),
        ):
            result = subprocess.run(
                [compiler, "/nologo", "/O2", "/W4", "/WX", "/MT", *extra,
                 str(root / "tests" / source), "/Fo" + str(build / (source + ".obj")),
                 "/Fe" + str(target)],
                cwd=build, env=env, capture_output=True, text=True, timeout=60,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        # Check the fixture's exported value in this test runner too. The remote
        # load below is still exclusively in the child fixture we just started.
        local_library = ct.WinDLL(str(library))
        local_library.fixture_value.argtypes = []
        local_library.fixture_value.restype = ct.c_int
        self.assertEqual(local_library.fixture_value(), 42)
        fixture = subprocess.Popen([str(executable)], creationflags=subprocess.CREATE_NO_WINDOW)
        try:
            deadline = time.monotonic() + 5
            while True:
                try:
                    wp.modules(fixture.pid)
                    break
                except OSError:
                    if time.monotonic() > deadline:
                        raise
                    time.sleep(0.02)
            self.assertIsNone(wp._loaded_module(fixture.pid, library))
            loaded = wp.load_library(fixture.pid, library, allow_process_name=executable.name,
                                     expected_exe_path=executable)
            self.assertEqual(wp._canonical(loaded.path), wp._canonical(library))
            self.assertGreater(loaded.base, 0)
            self.assertEqual(wp.load_library(fixture.pid, library, allow_process_name=executable.name), loaded)
            self.assertEqual(len([module for module in wp.modules(fixture.pid)
                                  if wp._canonical(module.path) == wp._canonical(library)]), 1)
            self.assertIsNone(fixture.poll(), "The test fixture must still be running after load")
        finally:
            # Never enumerate or terminate any other process.
            fixture.terminate()
            fixture.wait(timeout=5)


if __name__ == "__main__":
    unittest.main()
