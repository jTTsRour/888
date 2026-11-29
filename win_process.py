"""Small, explicit Windows x64 process helper for the Dota skin launcher.

This module does not enable privileges, elevate, bypass protections, inject
shellcode, or manually map images. ``load_library`` asks the target's ordinary
Windows loader to load an absolute DLL path, then verifies the loaded module.
Nothing is done at import time.
"""

from __future__ import annotations

from contextlib import contextmanager
import ctypes as ct
from ctypes import wintypes as wt
from dataclasses import dataclass
import os
from pathlib import Path
import platform
import struct
import sys
import time
from typing import Iterator


TH32CS_SNAPPROCESS = 0x00000002
TH32CS_SNAPMODULE = 0x00000008
TH32CS_SNAPMODULE32 = 0x00000010
ERROR_NO_MORE_FILES = 18
ERROR_BAD_LENGTH = 24
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
PROCESS_INJECTION_ACCESS = 0x0002 | 0x0400 | 0x0008 | 0x0020 | 0x0010
MEM_COMMIT = 0x1000
MEM_RESERVE = 0x2000
MEM_RELEASE = 0x8000
PAGE_READWRITE = 0x04
WAIT_OBJECT_0 = 0
WAIT_TIMEOUT = 258
WAIT_FAILED = 0xFFFFFFFF
IMAGE_FILE_MACHINE_UNKNOWN = 0
IMAGE_FILE_MACHINE_AMD64 = 0x8664
INVALID_HANDLE_VALUE = ct.c_void_p(-1).value
MAX_PATH = 260
_API = None


class WinProcessError(OSError):
    """A Windows operation failed; ``winerror`` preserves its error code."""

    def __init__(self, action: str, code: int | None = None):
        code = ct.get_last_error() if code is None else code
        detail = ct.FormatError(code).strip() if os.name == "nt" else str(code)
        super().__init__(code, f"{action}: {detail}")
        self.winerror = code


class InjectionTimeoutError(TimeoutError):
    """Loader still runs; its argument is deliberately not freed underneath it."""

    def __init__(self, pid: int, address: int, timeout_ms: int):
        self.pid = pid
        self.remote_memory_address = address
        super().__init__(
            f"The DLL loader in PID {pid} did not finish within {timeout_ms} ms. "
            "Its path buffer remains allocated until the target exits; "
            "do not retry automatically."
        )


@dataclass(frozen=True)
class ProcessInfo:
    pid: int
    name: str
    path: str | None


@dataclass(frozen=True)
class ModuleInfo:
    name: str
    path: str
    base: int
    size: int


class PROCESSENTRY32W(ct.Structure):
    _fields_ = [
        ("dwSize", wt.DWORD), ("cntUsage", wt.DWORD),
        ("th32ProcessID", wt.DWORD), ("th32DefaultHeapID", ct.c_size_t),
        ("th32ModuleID", wt.DWORD), ("cntThreads", wt.DWORD),
        ("th32ParentProcessID", wt.DWORD), ("pcPriClassBase", wt.LONG),
        ("dwFlags", wt.DWORD), ("szExeFile", wt.WCHAR * MAX_PATH),
    ]


class MODULEENTRY32W(ct.Structure):
    _fields_ = [
        ("dwSize", wt.DWORD), ("th32ModuleID", wt.DWORD),
        ("th32ProcessID", wt.DWORD), ("GlblcntUsage", wt.DWORD),
        ("ProccntUsage", wt.DWORD), ("modBaseAddr", ct.c_void_p),
        ("modBaseSize", wt.DWORD), ("hModule", wt.HMODULE),
        ("szModule", wt.WCHAR * 256), ("szExePath", wt.WCHAR * MAX_PATH),
    ]


def _kernel32():
    global _API
    if os.name != "nt":
        raise OSError("Windows is required for process operations")
    if _API is None:
        api = ct.WinDLL("kernel32", use_last_error=True)
        signatures = {
            "CreateToolhelp32Snapshot": ([wt.DWORD, wt.DWORD], wt.HANDLE),
            "Process32FirstW": ([wt.HANDLE, ct.POINTER(PROCESSENTRY32W)], wt.BOOL),
            "Process32NextW": ([wt.HANDLE, ct.POINTER(PROCESSENTRY32W)], wt.BOOL),
            "Module32FirstW": ([wt.HANDLE, ct.POINTER(MODULEENTRY32W)], wt.BOOL),
            "Module32NextW": ([wt.HANDLE, ct.POINTER(MODULEENTRY32W)], wt.BOOL),
            "OpenProcess": ([wt.DWORD, wt.BOOL, wt.DWORD], wt.HANDLE),
            "CloseHandle": ([wt.HANDLE], wt.BOOL),
            "QueryFullProcessImageNameW": ([wt.HANDLE, wt.DWORD, wt.LPWSTR, ct.POINTER(wt.DWORD)], wt.BOOL),
            "GetCurrentProcess": ([], wt.HANDLE),
            "IsWow64Process": ([wt.HANDLE, ct.POINTER(wt.BOOL)], wt.BOOL),
            "GetModuleHandleW": ([wt.LPCWSTR], wt.HMODULE),
            "GetProcAddress": ([wt.HMODULE, ct.c_char_p], ct.c_void_p),
            # FROM_ADDRESS treats lpModuleName as an address, not a string.
            "GetModuleHandleExW": ([wt.DWORD, ct.c_void_p, ct.POINTER(wt.HMODULE)], wt.BOOL),
            "GetModuleFileNameW": ([wt.HMODULE, wt.LPWSTR, wt.DWORD], wt.DWORD),
            "VirtualAllocEx": ([wt.HANDLE, ct.c_void_p, ct.c_size_t, wt.DWORD, wt.DWORD], ct.c_void_p),
            "VirtualFreeEx": ([wt.HANDLE, ct.c_void_p, ct.c_size_t, wt.DWORD], wt.BOOL),
            "WriteProcessMemory": ([wt.HANDLE, ct.c_void_p, ct.c_void_p, ct.c_size_t, ct.POINTER(ct.c_size_t)], wt.BOOL),
            "CreateRemoteThread": ([wt.HANDLE, ct.c_void_p, ct.c_size_t, ct.c_void_p, ct.c_void_p, wt.DWORD, ct.POINTER(wt.DWORD)], wt.HANDLE),
            "WaitForSingleObject": ([wt.HANDLE, wt.DWORD], wt.DWORD),
            "GetExitCodeThread": ([wt.HANDLE, ct.POINTER(wt.DWORD)], wt.BOOL),
        }
        for name, (args, result) in signatures.items():
            fn = getattr(api, name)
            fn.argtypes, fn.restype = args, result
        if hasattr(api, "IsWow64Process2"):
            api.IsWow64Process2.argtypes = [wt.HANDLE, ct.POINTER(wt.WORD), ct.POINTER(wt.WORD)]
            api.IsWow64Process2.restype = wt.BOOL
        _API = api
    return _API


def _pid(pid: int) -> int:
    if isinstance(pid, bool) or not isinstance(pid, int) or not 0 < pid <= 0xFFFFFFFF:
        raise ValueError("PID must be an integer from 1 to 4294967295")
    return pid


@contextmanager
def _handle(handle, action: str) -> Iterator[int]:
    if not handle or handle == INVALID_HANDLE_VALUE:
        raise WinProcessError(action)
    try:
        yield handle
    finally:
        _kernel32().CloseHandle(handle)


def _snapshot(flags: int, pid: int):
    api = _kernel32()
    for attempt in range(8):
        snapshot = api.CreateToolhelp32Snapshot(flags, pid)
        if snapshot and snapshot != INVALID_HANDLE_VALUE:
            return snapshot
        code = ct.get_last_error()
        if code != ERROR_BAD_LENGTH or attempt == 7:
            raise WinProcessError(f"CreateToolhelp32Snapshot({pid})", code)
        time.sleep(0.01)
    raise AssertionError("unreachable")


def _path_for_handle(handle) -> str:
    api = _kernel32()
    buffer = ct.create_unicode_buffer(32768)
    count = wt.DWORD(len(buffer))
    if not api.QueryFullProcessImageNameW(handle, 0, buffer, ct.byref(count)):
        raise WinProcessError("QueryFullProcessImageNameW")
    return buffer.value


def process_path(pid: int) -> str:
    """Get the executable's absolute path using a read-only process handle."""
    pid = _pid(pid)
    api = _kernel32()
    with _handle(api.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid), f"OpenProcess({pid})") as process:
        return _path_for_handle(process)


def processes(name: str = "dota2.exe") -> list[ProcessInfo]:
    """Find processes by executable basename; inaccessible paths are ``None``."""
    if not isinstance(name, str) or not name or Path(name).name != name:
        raise ValueError("Process name must be a non-empty executable basename")
    api = _kernel32()
    found = []
    with _handle(_snapshot(TH32CS_SNAPPROCESS, 0), "Process snapshot") as snapshot:
        entry = PROCESSENTRY32W()
        entry.dwSize = ct.sizeof(entry)
        success = api.Process32FirstW(snapshot, ct.byref(entry))
        while success:
            if entry.szExeFile.casefold() == name.casefold():
                try:
                    path = process_path(entry.th32ProcessID)
                except OSError:
                    path = None
                found.append(ProcessInfo(entry.th32ProcessID, entry.szExeFile, path))
            success = api.Process32NextW(snapshot, ct.byref(entry))
        code = ct.get_last_error()
        if code != ERROR_NO_MORE_FILES:
            raise WinProcessError("Enumerating processes", code)
    return sorted(found, key=lambda process: process.pid)


def modules(pid: int) -> list[ModuleInfo]:
    """Enumerate modules using Toolhelp; retry snapshots during loader changes."""
    pid = _pid(pid)
    api = _kernel32()
    with _handle(_snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid), "Module snapshot") as snapshot:
        entry = MODULEENTRY32W()
        entry.dwSize = ct.sizeof(entry)
        found = []
        success = api.Module32FirstW(snapshot, ct.byref(entry))
        while success:
            found.append(ModuleInfo(entry.szModule, entry.szExePath, entry.modBaseAddr or 0, entry.modBaseSize))
            success = api.Module32NextW(snapshot, ct.byref(entry))
        code = ct.get_last_error()
        if code != ERROR_NO_MORE_FILES:
            raise WinProcessError(f"Enumerating modules in PID {pid}", code)
        return found


def _ensure_amd64(process) -> None:
    api = _kernel32()
    if ct.sizeof(ct.c_void_p) != 8:
        raise ValueError("The launcher must run as a 64-bit Python process")
    check = getattr(api, "IsWow64Process2", None)
    if check is not None:
        for handle, label in ((api.GetCurrentProcess(), "launcher"), (process, "target")):
            machine, native = wt.WORD(), wt.WORD()
            if not check(handle, ct.byref(machine), ct.byref(native)):
                raise WinProcessError(f"IsWow64Process2({label})")
            effective = native.value if machine.value == IMAGE_FILE_MACHINE_UNKNOWN else machine.value
            if effective != IMAGE_FILE_MACHINE_AMD64:
                raise ValueError(f"The {label} must be an AMD64 process")
    else:
        if platform.machine().upper() not in {"AMD64", "X86_64"}:
            raise ValueError("The launcher requires an AMD64 Windows system")
        wow64 = wt.BOOL()
        if not api.IsWow64Process(process, ct.byref(wow64)):
            raise WinProcessError("IsWow64Process")
        if wow64.value:
            raise ValueError("The target must be a 64-bit process")


def _dll_path(path: str | os.PathLike[str]) -> Path:
    dll = Path(path).expanduser().resolve(strict=True)
    if not dll.is_file() or dll.suffix.casefold() != ".dll":
        raise ValueError("DLL path must point to an existing .dll file")
    with dll.open("rb") as file:
        if file.read(2) != b"MZ":
            raise ValueError("DLL does not have a PE DOS header")
        file.seek(0x3C)
        offset_data = file.read(4)
        if len(offset_data) != 4:
            raise ValueError("Truncated DLL DOS header")
        offset = struct.unpack("<I", offset_data)[0]
        if offset < 64 or offset > dll.stat().st_size - 24:
            raise ValueError("Invalid DLL PE header offset")
        file.seek(offset)
        header = file.read(24)
        if header[:4] != b"PE\x00\x00" or struct.unpack_from("<H", header, 4)[0] != IMAGE_FILE_MACHINE_AMD64:
            raise ValueError("DLL must be an AMD64 PE image")
        if not struct.unpack_from("<H", header, 22)[0] & 0x2000:
            raise ValueError("PE image is not marked as a DLL")
    return dll


def _canonical(path: str | os.PathLike[str]) -> str:
    return os.path.normcase(os.path.realpath(path))


def _loaded_module(pid: int, dll: Path) -> ModuleInfo | None:
    wanted = _canonical(dll)
    return next((module for module in modules(pid) if _canonical(module.path) == wanted), None)


def _remote_load_library_address(pid: int) -> int:
    api = _kernel32()
    kernel = api.GetModuleHandleW("kernel32.dll")
    if not kernel:
        raise WinProcessError("GetModuleHandleW(kernel32.dll)")
    address = api.GetProcAddress(kernel, b"LoadLibraryW")
    if not address:
        raise WinProcessError("GetProcAddress(LoadLibraryW)")
    owner = wt.HMODULE()
    # 0x4 = FROM_ADDRESS; 0x2 = UNCHANGED_REFCOUNT.
    if not api.GetModuleHandleExW(0x4 | 0x2, address, ct.byref(owner)):
        raise WinProcessError("Finding the LoadLibraryW owner module")
    owner_name = ct.create_unicode_buffer(32768)
    length = api.GetModuleFileNameW(owner, owner_name, len(owner_name))
    if not length or length >= len(owner_name):
        raise WinProcessError("GetModuleFileNameW(LoadLibraryW owner)")
    local_base = owner.value
    offset = address - local_base
    owner_basename = Path(owner_name.value).name.casefold()
    target_owner = next((module for module in modules(pid) if module.name.casefold() == owner_basename), None)
    if target_owner is None:
        raise RuntimeError(f"The target has not loaded {owner_basename}")
    # Compare the actual module paths too: an identically named different image
    # need not export the same code at the same relative offset.
    if _canonical(target_owner.path) != _canonical(owner_name.value):
        raise RuntimeError("The target loader module differs from the launcher's system module")
    if not 0 <= offset < target_owner.size:
        raise RuntimeError("LoadLibraryW falls outside the target owner module")
    return target_owner.base + offset


def load_library(
    pid: int,
    dll_path: str | os.PathLike[str],
    timeout_ms: int = 30000,
    *,
    allow_process_name: str | None = None,
    expected_exe_path: str | os.PathLike[str] | None = None,
) -> ModuleInfo:
    """Load a DLL in x64 Dota, returning its verified module record.

    ``allow_process_name`` exists only for named test fixtures; names other than
    ``dota2.exe`` must end with ``_fixture.exe``. No automatic retry is made on
    timeout, because a loader thread may still be using its path buffer.
    ``expected_exe_path`` pins the executable to an installation, checked using
    the same process handle before any remote allocation or write.
    """
    pid = _pid(pid)
    if isinstance(timeout_ms, bool) or not isinstance(timeout_ms, int) or not 1 <= timeout_ms < 0xFFFFFFFF:
        raise ValueError("timeout_ms must be an integer between 1 and 4294967294")
    allowed = "dota2.exe" if allow_process_name is None else allow_process_name
    if not isinstance(allowed, str) or Path(allowed).name != allowed or not (
        allowed.casefold() == "dota2.exe" or allowed.casefold().endswith("_fixture.exe")
    ):
        raise ValueError("Only dota2.exe or an explicitly named *_fixture.exe test target is allowed")
    dll = _dll_path(dll_path)
    api = _kernel32()
    with _handle(api.OpenProcess(PROCESS_INJECTION_ACCESS, False, pid), f"OpenProcess({pid})") as process:
        # Query on this same handle, so PID reuse cannot select a different exe.
        actual = _path_for_handle(process)
        if Path(actual).name.casefold() != allowed.casefold():
            raise ValueError(f"Refusing target {Path(actual).name!r}; expected {allowed!r}")
        if expected_exe_path is not None:
            expected = Path(expected_exe_path).expanduser().resolve()
            if _canonical(actual) != _canonical(expected):
                raise ValueError(
                    f"Refusing executable path {actual!r}; expected {str(expected)!r}"
                )
        _ensure_amd64(process)
        existing = _loaded_module(pid, dll)
        if existing is not None:
            return existing
        loader = _remote_load_library_address(pid)
        payload = (str(dll) + "\x00").encode("utf-16-le")
        buffer = ct.create_string_buffer(payload)
        remote = api.VirtualAllocEx(process, None, len(payload), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE)
        if not remote:
            raise WinProcessError("VirtualAllocEx(DLL path)")
        thread_started = False
        thread_finished = False
        try:
            written = ct.c_size_t()
            if not api.WriteProcessMemory(process, remote, buffer, len(payload), ct.byref(written)):
                raise WinProcessError("WriteProcessMemory(DLL path)")
            if written.value != len(payload):
                raise RuntimeError(f"DLL path write was incomplete ({written.value}/{len(payload)} bytes)")
            thread_id = wt.DWORD()
            thread = api.CreateRemoteThread(process, None, 0, loader, remote, 0, ct.byref(thread_id))
            with _handle(thread, "CreateRemoteThread(LoadLibraryW)") as thread:
                thread_started = True
                wait = api.WaitForSingleObject(thread, timeout_ms)
                if wait == WAIT_TIMEOUT:
                    raise InjectionTimeoutError(pid, remote, timeout_ms)
                if wait == WAIT_FAILED:
                    raise WinProcessError("WaitForSingleObject(loader)")
                if wait != WAIT_OBJECT_0:
                    raise RuntimeError(f"Unexpected loader wait status: {wait:#x}")
                thread_finished = True
                exit_code = wt.DWORD()
                if not api.GetExitCodeThread(thread, ct.byref(exit_code)):
                    raise WinProcessError("GetExitCodeThread(loader)")
            # A DLL handle is 64 bits; GetExitCodeThread truncates it to DWORD.
            # Even a zero exit code is only a hint. The module list is proof.
            loaded = _loaded_module(pid, dll)
            if loaded is None:
                raise RuntimeError(
                    f"The loader finished (thread result {exit_code.value:#x}), "
                    f"but {dll.name} is not present in PID {pid}. "
                    "The DLL may have missing dependencies or rejected initialization."
                )
            return loaded
        finally:
            if not thread_started or thread_finished:
                # Size must be zero when releasing the entire reservation.
                pending_error = sys.exc_info()[1]
                if not api.VirtualFreeEx(process, remote, 0, MEM_RELEASE):
                    cleanup_error = WinProcessError("VirtualFreeEx(DLL path)")
                    if pending_error is None:
                        raise cleanup_error
                    pending_error.add_note(str(cleanup_error))
