"""Read bounded Git objects without consulting the working tree."""

import os
import subprocess
import threading
from pathlib import Path

_TIMEOUT = 15


class _GitError(RuntimeError):
    """Report an incomplete or unavailable Git lookup."""


def _git_environment() -> dict[str, str]:
    """Prevent inherited Git settings, optional writes, and network fetches."""
    allowed = {"PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "HOME", "USERPROFILE", "TMP", "TEMP"}
    env = {key: value for key, value in os.environ.items() if key.upper() in allowed}
    env.update({
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_OPTIONAL_LOCKS": "0",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_NO_REPLACE_OBJECTS": "1",
        "GIT_NO_LAZY_FETCH": "1",
        "LC_ALL": "C",
    })
    return env


def _git(root: Path, *args: str, limit: int) -> bytes:
    """Run a bounded read-only Git lookup without shell interpretation."""
    command = ["git", "--no-optional-locks", "--literal-pathspecs", "-C", str(root), *args]
    try:
        process = subprocess.Popen(
            command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, env=_git_environment(),
        )
    except OSError as exc:
        raise _GitError("Unable to start Git") from exc
    output = bytearray()
    errors: list[OSError] = []

    def read_bounded() -> None:
        """Read at most one byte past the declared output limit."""
        assert process.stdout is not None
        try:
            while len(output) <= limit:
                chunk = process.stdout.read(min(65536, limit + 1 - len(output)))
                if not chunk:
                    return
                output.extend(chunk)
        except OSError as exc:
            errors.append(exc)

    reader = threading.Thread(target=read_bounded, daemon=True)
    reader.start()
    try:
        reader.join(_TIMEOUT)
        if reader.is_alive():
            raise _GitError("Git lookup timed out")
        if len(output) > limit:
            raise _GitError("Git output exceeds the size limit")
        if errors:
            raise _GitError("Git output could not be read") from errors[0]
        try:
            if process.wait(timeout=_TIMEOUT) != 0:
                raise _GitError("Git lookup failed")
        except subprocess.TimeoutExpired as exc:
            raise _GitError("Git lookup timed out") from exc
        return bytes(output)
    finally:
        if process.poll() is None:
            try:
                process.kill()
            except ProcessLookupError:
                pass
        process.wait()
        reader.join()
        if process.stdout is not None:
            process.stdout.close()
