"""Helpers for spawning and supervising the channel-front and channel-back binaries."""

from __future__ import annotations

import os
import shutil
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Iterable, List, Optional


class ProcSupervisor:
    """Spawn a child process and guarantee it is killed on test teardown."""

    def __init__(self, name: str, args: List[str], cwd: Optional[str] = None,
                 env: Optional[dict] = None, log_path: Optional[Path] = None):
        self.name = name
        self.args = args
        self.cwd = cwd
        self.env = env or os.environ.copy()
        self.proc: Optional[subprocess.Popen] = None
        self.log_path = log_path
        self._log_file = None

    def start(self, timeout: float = 5.0) -> None:
        if self.log_path:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            self._log_file = open(self.log_path, "wb")
            stdout = self._log_file
            stderr = subprocess.STDOUT
        else:
            stdout = subprocess.DEVNULL
            stderr = subprocess.DEVNULL
        creationflags = 0
        if os.name == "nt":
            creationflags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        env = dict(self.env)
        env.setdefault("RUST_LOG", "debug,socks_channel_service=trace")
        self.proc = subprocess.Popen(
            self.args,
            stdout=stdout,
            stderr=stderr,
            cwd=self.cwd,
            env=env,
            creationflags=creationflags,
        )
        self._wait_until_ready(timeout=timeout)

    def _wait_until_ready(self, timeout: float) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.proc and self.proc.poll() is not None:
                self._dump_log_and_die("exited early")
            time.sleep(0.1)
        if self.proc and self.proc.poll() is not None:
            self._dump_log_and_die("exited early")

    def _dump_log_and_die(self, why: str) -> None:
        log_tail = ""
        if self.log_path and self.log_path.exists():
            log_tail = "\n--- log tail ---\n" + self.log_path.read_text(errors="replace")[-2000:]
        raise RuntimeError(f"{self.name} {why} (rc={self.proc.returncode if self.proc else '?'}): {log_tail}")

    def stop(self, timeout: float = 5.0) -> None:
        if self.proc is None:
            return
        try:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=timeout)
        except Exception:
            pass
        if self._log_file is not None:
            try:
                self._log_file.close()
            except Exception:
                pass
            self._log_file = None
        self.proc = None

    def is_alive(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def wait_for_port(self, host: str, port: int, timeout: float = 5.0) -> None:
        import socket
        deadline = time.monotonic() + timeout
        last_err: Optional[Exception] = None
        while time.monotonic() < deadline:
            if self.proc and self.proc.poll() is not None:
                self._dump_log_and_die("died before port opened")
            try:
                with socket.create_connection((host, port), timeout=0.2):
                    return
            except Exception as e:
                last_err = e
            time.sleep(0.05)
        raise RuntimeError(f"{self.name} port {host}:{port} not ready in {timeout}s: {last_err}")


def ensure_binary(path: Path) -> Path:
    if not path.exists():
        raise RuntimeError(f"binary not found: {path}; run 'cd rust && cargo build' first")
    return path