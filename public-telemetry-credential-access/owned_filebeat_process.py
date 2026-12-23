"""Windows-only lifecycle control for a child created in a dedicated hidden console.

Never attaches to a user-selected PID. Before generating a control event, verifies
that the console contains exactly the owned child and this helper. No service or
desktop input is used. Call in a separate Python helper, not an interactive REPL.
"""
import ctypes
from ctypes import wintypes
import json
import os
from pathlib import Path
import subprocess
import time


def read_log(path: Path) -> list[dict]:
    if not path.exists():
        return []
    records = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            records.append(json.loads(line))
        except ValueError:
            continue
    return records


class OwnedFilebeat:
    def __init__(self, executable: Path, config: Path, state: Path, log: Path, environment: dict):
        if os.name != "nt":
            raise RuntimeError("owned console lifecycle requires Windows")
        self.log_path = log
        self.handle = log.open("wb")
        startup = subprocess.STARTUPINFO()
        startup.dwFlags = subprocess.STARTF_USESHOWWINDOW
        startup.wShowWindow = subprocess.SW_HIDE
        self.process = subprocess.Popen([str(executable), "-c", str(config),
            "--path.data", str(state), "--path.logs", str(log.parent / "private-logs")],
            env=environment, stdin=subprocess.DEVNULL, stdout=self.handle, stderr=self.handle,
            startupinfo=startup, creationflags=subprocess.CREATE_NEW_CONSOLE)

    def wait_started(self, timeout=20) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                raise RuntimeError("owned Filebeat exited before its input started; inspect private log")
            if any("Starting input" in r.get("message", "") for r in read_log(self.log_path)):
                return
            time.sleep(0.2)
        raise RuntimeError("owned Filebeat input did not report start")

    def stop(self) -> dict:
        if self.process.poll() is not None:
            raise RuntimeError("child exited before the controlled stop")
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.FreeConsole.restype = wintypes.BOOL
        kernel.AttachConsole.argtypes = [wintypes.DWORD]
        kernel.AttachConsole.restype = wintypes.BOOL
        kernel.GetConsoleProcessList.argtypes = [ctypes.POINTER(wintypes.DWORD), wintypes.DWORD]
        kernel.GetConsoleProcessList.restype = wintypes.DWORD
        kind = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.DWORD)
        kernel.SetConsoleCtrlHandler.argtypes = [kind, wintypes.BOOL]
        kernel.SetConsoleCtrlHandler.restype = wintypes.BOOL
        kernel.GenerateConsoleCtrlEvent.argtypes = [wintypes.DWORD, wintypes.DWORD]
        kernel.GenerateConsoleCtrlEvent.restype = wintypes.BOOL

        @kind
        def handler(event):
            return event == 1

        kernel.FreeConsole()  # This helper only; other console members are unaffected.
        attached = False
        try:
            if not kernel.AttachConsole(self.process.pid):
                raise ctypes.WinError(ctypes.get_last_error())
            attached = True
            members = (wintypes.DWORD * 8)()
            count = kernel.GetConsoleProcessList(members, len(members))
            if count != 2 or set(members[:count]) != {os.getpid(), self.process.pid}:
                raise RuntimeError("refusing control event: console has an unexpected process")
            if not kernel.SetConsoleCtrlHandler(handler, True):
                raise ctypes.WinError(ctypes.get_last_error())
            if not kernel.GenerateConsoleCtrlEvent(1, 0):  # Only this verified dedicated console.
                raise ctypes.WinError(ctypes.get_last_error())
            code = self.process.wait(timeout=20)
        finally:
            if attached:
                kernel.FreeConsole()
        self.handle.close()
        messages = [r.get("message", "") for r in read_log(self.log_path)]
        if code != 0 or "Stopping filebeat" not in messages or "filebeat stopped." not in messages:
            raise RuntimeError("no complete graceful-stop evidence; inspect private runtime log")
        return {"signal": "CTRL_BREAK_EVENT", "dedicated_console_scope_verified": True,
                "exit_code": code, "stopping_message_observed": True, "stopped_message_observed": True}

    def cleanup(self) -> None:
        """Failure cleanup only, never reported as a graceful stop."""
        if self.process.poll() is None:
            self.process.terminate()
            self.process.wait(timeout=10)
        if not self.handle.closed:
            self.handle.close()
