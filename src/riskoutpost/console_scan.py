"""Run one local triage command and retain bounded, streaming progress."""

import codecs
import os
import subprocess
import sys
import threading
from pathlib import Path

from pydantic import ValidationError

from riskoutpost.domain.models import GateStatus
from riskoutpost.triage import TriageResult

_LOG_LIMIT = 256 * 1024
_REPORT_LIMIT = 10 * 1024 * 1024


class ScanJob:
    """Own a scanner process independently of Streamlit reruns."""

    def __init__(self, repository: Path, *, command: list[str] | None = None) -> None:
        self.repository = repository.resolve(strict=True)
        if not self.repository.is_dir():
            raise ValueError("Select an existing folder to scan.")
        env = os.environ.copy()
        env["PYTHONUNBUFFERED"] = "1"
        env["PYTHONUTF8"] = "1"
        self._process = subprocess.Popen(
            command
            or [sys.executable, "-u", "-m", "riskoutpost.cli", "triage", str(self.repository)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
        )
        self._lock = threading.Lock()
        self._log = ""
        self._truncated = False
        self._done = False
        self._stop_requested = False
        self._error: str | None = None
        self._report: TriageResult | None = None
        threading.Thread(target=self._run, daemon=True).start()

    def _append(self, text: str) -> None:
        with self._lock:
            data = (self._log + text).encode("utf-8")
            if len(data) > _LOG_LIMIT:
                data = data[-_LOG_LIMIT:]
                self._truncated = True
            self._log = data.decode("utf-8", errors="ignore")

    def snapshot(self) -> tuple[bool, str, str | None, TriageResult | None]:
        """Return a consistent view of progress, result, and failure."""
        with self._lock:
            prefix = "[Earlier log output truncated]\n" if self._truncated else ""
            return self._done, prefix + self._log, self._error, self._report

    def is_stopping(self) -> bool:
        """Indicate whether the user requested cancellation."""
        with self._lock:
            return self._stop_requested and not self._done

    def stop(self) -> bool:
        """Stop the owned scanner process, unless it has already exited."""
        with self._lock:
            if self._done or self._stop_requested or self._process.poll() is not None:
                return False
            self._stop_requested = True
            try:
                self._process.kill()
            except OSError:
                self._stop_requested = False
                if self._process.poll() is not None:
                    return False
                raise
            return True

    def _run(self) -> None:
        assert self._process.stderr is not None
        assert self._process.stdout is not None
        stderr = self._process.stderr
        stream_errors: list[OSError] = []

        def read_log() -> None:
            decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
            try:
                while chunk := os.read(stderr.fileno(), 4096):
                    self._append(decoder.decode(chunk))
                self._append(decoder.decode(b"", final=True))
            except OSError as exc:
                stream_errors.append(exc)

        log_thread = threading.Thread(target=read_log, daemon=True)
        log_thread.start()
        report: TriageResult | None = None
        error: str | None = None
        try:
            data = self._process.stdout.read(_REPORT_LIMIT + 1)
            if len(data) > _REPORT_LIMIT:
                self._process.kill()
                raise ValueError("Scan report exceeds the 10 MiB limit.")
            exit_code = self._process.wait()
            log_thread.join(timeout=10)
            if log_thread.is_alive() or stream_errors:
                raise ValueError("Scan log stream could not be read completely.")
            with self._lock:
                stopped = self._stop_requested
            if stopped:
                self._append("\nScan stopped by user.\n")
                raise ValueError("Scan stopped by user.")
            if exit_code not in (0, 3):
                if data:
                    self._append(data.decode("utf-8", errors="replace"))
                raise ValueError(
                    f"Scan failed with exit code {exit_code}; inspect the terminal log."
                )
            report = TriageResult.model_validate_json(data)
            if (exit_code == 3) != (report.decision.decision.status is GateStatus.BLOCK):
                raise ValueError("Scan exit code does not match the reported gate status.")
            if Path(report.decision.decision.run.repository).resolve() != self.repository:
                raise ValueError("Scan result does not match the selected folder.")
        except (OSError, ValueError, ValidationError, subprocess.SubprocessError) as exc:
            error = str(exc)
        finally:
            if self._process.poll() is None:
                self._process.kill()
                self._process.wait()
            self._process.stdout.close()
            if not log_thread.is_alive():
                self._process.stderr.close()
            with self._lock:
                self._report = report
                self._error = error
                self._done = True
