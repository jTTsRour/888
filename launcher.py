"""Portable launcher for the locally built Dota 2 cosmetic module (Windows x64)."""
from __future__ import annotations

import argparse
import ctypes as ct
from ctypes import wintypes as wt
import hashlib
import json
import logging
import os
from pathlib import Path
import queue
import re
import struct
import subprocess
import sys
import threading
import time
import tkinter as tk
from tkinter import filedialog, ttk
import winreg

from scripts import check_compatibility as compatibility
import win_process

APP_DIR = Path(sys.executable).resolve().parent if getattr(sys, "frozen", False) else Path(__file__).resolve().parent
DATA_DIR = Path(getattr(sys, "_MEIPASS", APP_DIR))
LOG_DIR = APP_DIR / "logs"
MODULE_DIR = APP_DIR / "module"


class NativeSignals:
    """Per-process initialization handshake; old log files cannot signal success."""

    def __init__(self, pid: int):
        self.pid = pid
        self.handles: list[int] = []
        self.mutex = None
        self.api = ct.WinDLL("kernel32", use_last_error=True)
        self.api.CreateMutexW.argtypes = [ct.c_void_p, wt.BOOL, wt.LPCWSTR]
        self.api.CreateMutexW.restype = wt.HANDLE
        self.api.CreateEventW.argtypes = [ct.c_void_p, wt.BOOL, wt.BOOL, wt.LPCWSTR]
        self.api.CreateEventW.restype = wt.HANDLE
        self.api.ResetEvent.argtypes = [wt.HANDLE]
        self.api.ResetEvent.restype = wt.BOOL
        self.api.WaitForSingleObject.argtypes = [wt.HANDLE, wt.DWORD]
        self.api.WaitForSingleObject.restype = wt.DWORD
        self.api.ReleaseMutex.argtypes = [wt.HANDLE]
        self.api.ReleaseMutex.restype = wt.BOOL
        self.api.CloseHandle.argtypes = [wt.HANDLE]
        self.api.CloseHandle.restype = wt.BOOL

    def __enter__(self):
        mutex = self.api.CreateMutexW(None, True, f"Local\\DotaCosmetics.Attach.{self.pid}")
        if not mutex:
            raise ct.WinError(ct.get_last_error())
        if ct.get_last_error() == 183:  # ERROR_ALREADY_EXISTS; this handle owns nothing.
            self.api.CloseHandle(mutex)
            raise RuntimeError("Другой лаунчер уже подключается к этой Dota 2.")
        self.mutex = mutex
        try:
            for state in ("Ready", "Failed"):
                event = self.api.CreateEventW(None, True, False, f"Local\\DotaCosmetics.{state}.{self.pid}")
                if not event:
                    raise ct.WinError(ct.get_last_error())
                self.handles.append(event)
                if not self.api.ResetEvent(event):
                    raise ct.WinError(ct.get_last_error())
        except Exception:
            self.__exit__(None, None, None)
            raise
        return self

    def state(self) -> str | None:
        for handle, state in zip(self.handles, ("ready", "failed")):
            result = self.api.WaitForSingleObject(handle, 0)
            if result == 0:
                return state
            if result == 0xFFFFFFFF:
                raise ct.WinError(ct.get_last_error())
        return None

    def __exit__(self, *_):
        for handle in self.handles:
            self.api.CloseHandle(handle)
        self.handles.clear()
        if self.mutex:
            self.api.ReleaseMutex(self.mutex)
            self.api.CloseHandle(self.mutex)
            self.mutex = None


def unescape_vdf(value: str) -> str:
    return re.sub(r'\\([\\"])', r'\1', value)


def steam_roots() -> list[Path]:
    roots: list[Path] = []
    for hive, key_name, value_name in [
        (winreg.HKEY_CURRENT_USER, r"Software\Valve\Steam", "SteamPath"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Valve\Steam", "InstallPath"),
    ]:
        try:
            with winreg.OpenKey(hive, key_name) as key:
                roots.append(Path(winreg.QueryValueEx(key, value_name)[0]))
        except OSError:
            pass
    roots.extend(Path(p) for p in (r"C:\Games\Steam", r"C:\Program Files (x86)\Steam", r"C:\Program Files\Steam"))
    return list(dict.fromkeys(path.resolve() for path in roots if path.is_dir()))


def find_game(explicit: Path | None = None) -> Path:
    if explicit:
        candidate = compatibility.normalize_game_root(explicit)
        if not (candidate / "bin" / "win64" / "dota2.exe").is_file():
            raise ValueError("В выбранной папке не найден game/bin/win64/dota2.exe.")
        return candidate
    libraries = steam_roots()
    for root in list(libraries):
        library_list = root / "steamapps" / "libraryfolders.vdf"
        if library_list.is_file():
            text = library_list.read_text(encoding="utf-8-sig", errors="replace")
            libraries.extend(Path(unescape_vdf(path)) for path in re.findall(r'"path"\s*"((?:\\.|[^"\\])*)"', text))
    libraries.extend(Path(f"{drive}:\\SteamLibrary") for drive in "CDEFGHI")
    matches = []
    for library in dict.fromkeys(libraries):
        manifest = library / "steamapps" / "appmanifest_570.acf"
        if manifest.is_file():
            text = manifest.read_text(encoding="utf-8-sig", errors="replace")
            match = re.search(r'"installdir"\s*"((?:\\.|[^"\\])*)"', text)
            if match:
                install_name = unescape_vdf(match[1])
                # A manifest field is a folder name, never a shell command/path.
                if Path(install_name).name == install_name and ":" not in install_name:
                    game = library / "steamapps" / "common" / install_name / "game"
                    if (game / "bin" / "win64" / "dota2.exe").is_file():
                        matches.append(game.resolve())
    matches = list(dict.fromkeys(matches))
    if not matches:
        raise ValueError("Dota 2 не найдена. Укажи папку игры кнопкой «Папка Dota 2».")
    if len(matches) > 1:
        raise ValueError("Найдено несколько установок Dota 2. Выбери нужную папку.")
    return matches[0]


def find_steam(game_root: Path) -> Path:
    candidates = [root / "steam.exe" for root in steam_roots()]
    manifest = game_root.parents[2] / "appmanifest_570.acf"
    if manifest.is_file():
        match = re.search(r'"LauncherPath"\s*"((?:\\.|[^"\\])*)"', manifest.read_text(encoding="utf-8-sig", errors="replace"))
        if match:
            candidates.insert(0, Path(unescape_vdf(match[1])))
    for candidate in candidates:
        if candidate.name.lower() == "steam.exe" and candidate.is_file():
            return candidate.resolve()
    raise ValueError("Не найден Steam. Запусти Steam и повтори попытку.")


def sha256(path: Path) -> str:
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def verify_module() -> Path:
    dll = MODULE_DIR / "ovr_skins.dll"
    manifest_path = MODULE_DIR / "module_manifest.json"
    if not dll.is_file() or not manifest_path.is_file():
        raise ValueError("Нативный модуль ещё не собран: нет module/ovr_skins.dll и его манифеста.")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    header = DATA_DIR / "upstream" / "src" / "Misc" / "Patterns.h"
    offsets = DATA_DIR / "upstream" / "src" / "Misc" / "Offsets.h"
    expected = [(dll, "dll_sha256"), (header, "patterns_sha256"), (offsets, "offsets_sha256")]
    for path, key in expected:
        if sha256(path) != manifest.get(key):
            raise ValueError(f"Не совпадает версия {path.name}. Скопируй программу целиком или пересобери её.")
    return dll.resolve()


def scan_game(game_root: Path) -> dict:
    source = DATA_DIR / "upstream" / "src"
    report = compatibility.make_report(game_root, source, source / "Misc" / "Patterns.h")
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    (LOG_DIR / "compatibility.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return report


def launch_with_skins(game_root: Path, local: bool, notify, cancelled: threading.Event) -> None:
    if struct.calcsize("P") != 8:
        raise ValueError("Нужен 64-битный лаунчер.")
    notify("Проверяю сборку модуля…")
    dll = verify_module()
    notify("Проверяю совместимость с установленной Dota 2…")
    report = scan_game(game_root)
    blockers = compatibility.evaluate_for_launch(report)
    if blockers:
        raise ValueError("Модуль несовместим с этой версией Dota 2: " + "; ".join(blockers) + ". Подробности в logs/compatibility.json.")
    if cancelled.is_set():
        return
    existing = win_process.processes("dota2.exe")
    if len(existing) > 1:
        raise ValueError("Запущено несколько процессов Dota 2. Оставь один.")
    if local and existing:
        raise ValueError("Для локальной проверки закрой Dota 2: её нужно запустить с -insecure.")
    expected_exe = (game_root / "bin" / "win64" / "dota2.exe").resolve()
    if not existing:
        notify("Запускаю Dota 2 через Steam…")
        arguments = [str(find_steam(game_root)), "-applaunch", "570", "-novid"]
        if local:
            arguments.append("-insecure")
        subprocess.Popen(arguments, close_fds=True)
    deadline = time.monotonic() + 180
    process = None
    notify("Жду загрузки игры…")
    while time.monotonic() < deadline:
        if cancelled.wait(0.5):
            return
        running = win_process.processes("dota2.exe")
        if len(running) > 1:
            raise ValueError("Появилось несколько процессов Dota 2. Подключение остановлено.")
        if not running:
            continue
        process = running[0]
        if Path(win_process.process_path(process.pid)).resolve() != expected_exe:
            raise ValueError("Запущена другая установка Dota 2. Выбери её папку.")
        loaded = win_process.modules(process.pid)
        other = next((m for m in loaded if m.name.lower() == dll.name.lower()), None)
        if other:
            if Path(other.path).resolve() != dll:
                raise ValueError("В Dota 2 уже загружена другая сборка модуля. Нужен перезапуск игры.")
            notify("Модуль уже загружен. Для смены сборки нужен перезапуск Dota 2.")
            return
        names = {module.name.lower() for module in loaded}
        required = {"client.dll", "panorama.dll", "engine2.dll", "schemasystem.dll", "resourcesystem.dll", "steam_api64.dll", "v8.dll"}
        if required <= names:
            if cancelled.wait(5):
                return
            break
    else:
        raise TimeoutError("Dota 2 не загрузилась за 3 минуты. Проверь окно Steam и попробуй снова.")
    if process is None or cancelled.is_set():
        return
    # Recheck files immediately before touching the process: Steam can update them at startup.
    notify("Повторно проверяю файлы после запуска Steam…")
    fresh = scan_game(game_root)
    if compatibility.evaluate_for_launch(fresh) or fresh["modules"] != report["modules"]:
        raise ValueError("Во время запуска изменились файлы игры. Перезапусти лаунчер после обновления Steam.")
    if cancelled.is_set():
        return
    with NativeSignals(process.pid) as signals:
        if cancelled.is_set():
            return
        notify("Подключаю косметический модуль…")
        win_process.load_library(process.pid, dll, expected_exe_path=expected_exe)
        deadline = time.monotonic() + 45
        while time.monotonic() < deadline:
            if cancelled.wait(0.25):
                return
            state = signals.state()
            if state == "failed":
                raise RuntimeError("Модуль остановился при инициализации. Подробности: module/ovr_skins.log. Для повторной попытки перезапусти Dota 2.")
            if state == "ready":
                notify("Модуль подключён. Открой предмет в экипировке героя и нажми «+», затем надень его.\nСовместимость каждого предмета в матче проверяется отдельно.")
                return
            if not any(item.pid == process.pid for item in win_process.processes("dota2.exe")):
                raise RuntimeError("Dota 2 завершилась во время подключения. Смотри module/ovr_skins.log.")
    raise TimeoutError("Модуль загружен, но не подтвердил готовность. Смотри module/ovr_skins.log; перед повтором перезапусти Dota 2.")


class Launcher(tk.Tk):
    def __init__(self, game: Path | None, local: bool, autostart: bool):
        super().__init__()
        self.title("Dota Cosmetics")
        self.geometry("680x360")
        self.minsize(620, 340)
        self.configure(bg="#171b22")
        self.game = game
        self.local = local
        self.cancelled = threading.Event()
        self.events: queue.Queue[tuple[str, str]] = queue.Queue()
        self.running = False
        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure("TFrame", background="#171b22")
        style.configure("TLabel", background="#171b22", foreground="#e9edf2", font=("Segoe UI", 11))
        style.configure("Title.TLabel", font=("Segoe UI Semibold", 24))
        style.configure("Note.TLabel", foreground="#b6bfcb", font=("Segoe UI", 10))
        style.configure("TButton", font=("Segoe UI", 10), padding=(12, 8))
        frame = ttk.Frame(self, padding=28)
        frame.pack(fill="both", expand=True)
        ttk.Label(frame, text="Dota Cosmetics", style="Title.TLabel").pack(anchor="w")
        ttk.Label(frame, text="Локальная косметика · сборка из открытых исходников", style="Note.TLabel").pack(anchor="w", pady=(2, 16))
        self.status = tk.StringVar(value="Готов к запуску.")
        ttk.Label(frame, textvariable=self.status, wraplength=610, justify="left").pack(anchor="w", fill="x", pady=(0, 14))
        self.progress = ttk.Progressbar(frame, mode="indeterminate")
        self.progress.pack(fill="x", pady=(0, 16))
        controls = ttk.Frame(frame)
        controls.pack(fill="x")
        self.start_button = ttk.Button(controls, text="Запустить со скинами", command=lambda: self.start(False))
        self.start_button.pack(side="left")
        self.check_button = ttk.Button(controls, text="Проверить", command=lambda: self.start(True))
        self.check_button.pack(side="left", padx=8)
        self.folder_button = ttk.Button(controls, text="Папка Dota 2", command=self.choose_folder)
        self.folder_button.pack(side="left")
        ttk.Label(frame, text="Доступ к памяти может привести к блокировке аккаунта. Защита от VAC не гарантируется.",
                  style="Note.TLabel", wraplength=610).pack(anchor="w", pady=(18, 0))
        if local:
            ttk.Label(frame, text="Локальная проверка: -insecure, поиск онлайн-матча недоступен.", style="Note.TLabel").pack(anchor="w", pady=(5, 0))
        self.protocol("WM_DELETE_WINDOW", self.close)
        self.after(100, self.poll)
        if autostart:
            self.after(500, lambda: self.start(False))

    def choose_folder(self) -> None:
        selection = filedialog.askdirectory(title="Выбери папку dota 2 beta или game")
        if selection:
            self.game = Path(selection)
            self.status.set(f"Выбрана папка: {selection}")

    def start(self, only_check: bool) -> None:
        if self.running:
            return
        self.running = True
        for button in (self.start_button, self.check_button, self.folder_button):
            button.configure(state="disabled")
        self.progress.start(12)

        def notify(message: str) -> None:
            logging.info(message)
            self.events.put(("status", message))

        def worker() -> None:
            try:
                game_root = find_game(self.game)
                if only_check:
                    notify("Проверяю совместимость…")
                    report = scan_game(game_root)
                    blockers = compatibility.evaluate_for_launch(report)
                    if blockers:
                        raise ValueError("Не прошли проверку: " + "; ".join(blockers))
                    notify("Сигнатуры найдены. Проверка поведения в игре ещё требуется. Отчёт: logs/compatibility.json.")
                else:
                    launch_with_skins(game_root, self.local, notify, self.cancelled)
            except Exception as error:
                logging.exception("Operation failed")
                self.events.put(("status", str(error)))
            finally:
                self.events.put(("done", ""))

        threading.Thread(target=worker, daemon=True).start()

    def poll(self) -> None:
        while True:
            try:
                kind, message = self.events.get_nowait()
            except queue.Empty:
                break
            if kind == "status":
                self.status.set(message)
            else:
                self.progress.stop()
                self.running = False
                for button in (self.start_button, self.check_button, self.folder_button):
                    button.configure(state="normal")
        self.after(100, self.poll)

    def close(self) -> None:
        self.cancelled.set()
        self.destroy()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--game-root", type=Path)
    parser.add_argument("--local", action="store_true", help="Launch with -insecure for a local test")
    parser.add_argument("--check", action="store_true", help="Read-only compatibility check, no GUI or launch")
    parser.add_argument("--console", action="store_true", help="Run the launch flow without a GUI")
    parser.add_argument("--no-autostart", action="store_true")
    args = parser.parse_args(argv)
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(filename=LOG_DIR / "launcher.log", encoding="utf-8", level=logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s")
    if args.check or args.console:
        try:
            game_root = find_game(args.game_root)
            if args.check:
                report = scan_game(game_root)
                compatibility.print_text(report)
                return 1 if compatibility.evaluate_for_launch(report) else 0
            launch_with_skins(game_root, args.local, print, threading.Event())
            return 0
        except Exception as error:
            logging.exception("Command failed")
            print(str(error), file=sys.stderr)
            return 1
    Launcher(args.game_root, args.local, not args.no_autostart).mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
