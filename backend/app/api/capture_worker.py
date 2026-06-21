"""
NetGuard - capture supervisor (subprocess-based).

Replaces the old in-thread capture worker. The capture loop now runs
in a separate Python process so that NFStream's libpcap cleanup at
exit can't take down the FastAPI host process — a known Windows issue.

Same public interface as the original CaptureWorker (`start`, `stop`,
`status`) so the routes layer doesn't need to change. Internally:

  * `start(interface, duration?)` spawns
        `python -m app.api.capture_subprocess --interface ... --duration ...`
  * `stop(timeout)` sends a graceful signal (SIGBREAK on Windows /
        SIGTERM elsewhere), waits, escalates to terminate() if the
        child doesn't exit
  * `status()` reads the live process state plus counts from Mongo
        (flows + alerts inserted since this capture session started)
"""

from __future__ import annotations

import logging
import os
import signal
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from app.processing.flow_processor import FlowProcessor

logger = logging.getLogger(__name__)


_BACKEND_DIR = Path(__file__).resolve().parent.parent.parent

STATE_IDLE = "idle"
STATE_STARTING = "starting"
STATE_RUNNING = "running"
STATE_STOPPING = "stopping"
STATE_ERROR = "error"
STATE_CRASHED = "crashed"


@dataclass
class CaptureStatus:
    state: str
    interface: Optional[str] = None
    started_at: Optional[float] = None
    stopped_at: Optional[float] = None
    flows_seen: int = 0
    alerts_emitted: int = 0
    pid: Optional[int] = None
    exit_code: Optional[int] = None
    error: Optional[str] = None

    def as_dict(self) -> dict:
        return {
            "state": self.state, "interface": self.interface,
            "started_at": self.started_at, "stopped_at": self.stopped_at,
            "flows_seen": self.flows_seen, "alerts_emitted": self.alerts_emitted,
            "pid": self.pid, "exit_code": self.exit_code, "error": self.error,
        }


class CaptureWorker:
    """
    Subprocess-based capture supervisor. Class name kept for backward
    compatibility with deps.py / routes/capture.py.
    """

    def __init__(self, processor: FlowProcessor):
        # processor is unused (the subprocess builds its own) but kept in
        # the constructor signature so callers don't change.
        self._processor = processor
        self._proc: Optional[subprocess.Popen] = None
        self._lock = threading.Lock()
        self._interface: Optional[str] = None
        self._started_at: Optional[float] = None
        self._stopped_at: Optional[float] = None
        self._exit_code: Optional[int] = None
        self._error: Optional[str] = None

    # -------- public control --------

    def start(self, interface: str, duration_seconds: int | None = None,
              track: str = "auto") -> CaptureStatus:
        with self._lock:
            if self._proc is not None and self._proc.poll() is None:
                raise RuntimeError(f"capture already running (pid={self._proc.pid})")

            cmd = [
                sys.executable, "-u", "-m", "app.api.capture_subprocess",
                "--interface", interface,
            ]
            if duration_seconds:
                cmd.extend(["--duration", str(duration_seconds)])

            popen_kwargs_env = os.environ.copy()
            # Track override propagated to the subprocess via env var; the
            # subprocess's resolve_models_dir() picks it up. Defaults to
            # "auto" which means the auto-detect logic (Track D if validated).
            if track and track != "auto":
                popen_kwargs_env["NETGUARD_TRACK"] = track.lower().strip()
            else:
                popen_kwargs_env.pop("NETGUARD_TRACK", None)

            popen_kwargs: dict = {
                "cwd": str(_BACKEND_DIR),
                "env": popen_kwargs_env,
                "stdout": subprocess.DEVNULL,
                "stderr": subprocess.DEVNULL,
            }
            # On Windows, give the child its own process group so we can send
            # CTRL_BREAK_EVENT to it without taking down the parent.
            if sys.platform == "win32":
                popen_kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP

            try:
                self._proc = subprocess.Popen(cmd, **popen_kwargs)
            except Exception as e:
                self._error = f"spawn failed: {e}"
                logger.exception("Failed to spawn capture subprocess")
                raise

            self._interface = interface
            self._started_at = time.time()
            self._stopped_at = None
            self._exit_code = None
            self._error = None
            logger.info("Spawned capture subprocess: pid=%d, cmd=%s",
                        self._proc.pid, cmd)
        return self.status()

    def stop(self, timeout: float = 15.0) -> CaptureStatus:
        with self._lock:
            if self._proc is None or self._proc.poll() is not None:
                # Already exited / never started
                if self._proc is not None:
                    self._exit_code = self._proc.returncode
                self._proc = None
                self._stopped_at = self._stopped_at or time.time()
                return self.status_locked()

            pid = self._proc.pid
            logger.info("Stopping capture subprocess (pid=%d)", pid)

            # Step 1: graceful signal
            try:
                if sys.platform == "win32":
                    self._proc.send_signal(signal.CTRL_BREAK_EVENT)
                else:
                    self._proc.terminate()  # SIGTERM
            except (OSError, ValueError) as e:
                logger.warning("Send-signal failed: %s; falling through to terminate()", e)

        # Wait outside the lock so status() can be called
        try:
            self._proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            logger.warning("Subprocess didn't stop in %.1fs; force-killing", timeout)
            with self._lock:
                try:
                    self._proc.kill()
                except Exception:
                    pass
                try:
                    self._proc.wait(timeout=5)
                except Exception:
                    pass

        with self._lock:
            self._exit_code = self._proc.returncode if self._proc else None
            self._proc = None
            self._stopped_at = time.time()
            return self.status_locked()

    def status(self) -> CaptureStatus:
        with self._lock:
            return self.status_locked()

    def status_locked(self) -> CaptureStatus:
        """Build a CaptureStatus from current in-memory state. Caller holds lock."""
        if self._proc is not None:
            rc = self._proc.poll()
            if rc is None:
                state = STATE_RUNNING
                pid = self._proc.pid
                exit_code = None
            else:
                # Child exited unexpectedly (we didn't call stop)
                state = STATE_CRASHED if rc != 0 else STATE_IDLE
                pid = self._proc.pid
                exit_code = rc
                # Don't reap here — let stop() finalise.
        else:
            state = STATE_IDLE
            pid = None
            exit_code = self._exit_code

        flows, alerts = self._counts_since(self._started_at)

        return CaptureStatus(
            state=state, interface=self._interface,
            started_at=self._started_at, stopped_at=self._stopped_at,
            flows_seen=flows, alerts_emitted=alerts,
            pid=pid, exit_code=exit_code, error=self._error,
        )

    # -------- helpers --------

    @staticmethod
    def _counts_since(started_at: float | None) -> tuple[int, int]:
        """Read flows + alerts inserted since the capture started from Mongo."""
        if started_at is None:
            return 0, 0
        try:
            from app.db.connection import get_db
            from app.db.schema import COLL_ALERTS, COLL_FLOWS

            db = get_db()
            since = datetime.fromtimestamp(started_at, tz=timezone.utc)
            flows = db[COLL_FLOWS].count_documents({"timestamp": {"$gte": since}})
            alerts = db[COLL_ALERTS].count_documents({"timestamp": {"$gte": since}})
            return int(flows), int(alerts)
        except Exception as e:
            logger.warning("status counts failed: %s", e)
            return 0, 0
