"""Run pre-provisioned, secret-free candidate tests in rootless Podman."""

import json
import re
import subprocess
from collections.abc import Sequence
from typing import Literal
from uuid import uuid4

from pydantic import Field

from riskoutpost.domain.models import DomainModel

_CONTROL_TIMEOUT = 30
_IMAGE_ID = re.compile(r"sha256:[0-9a-f]{64}\Z")
_CONTAINER_ID = re.compile(r"[0-9a-f]{64}\Z")


class IsolatedRunnerError(RuntimeError):
    """Report a runtime or container cleanup failure."""


class IsolatedTestResult(DomainModel):
    """Describe the outcome of an isolated test command."""

    status: Literal["passed", "failed", "timed_out"]
    exit_code: int | None = Field(default=None, ge=0, le=255)


def _control(*arguments: str) -> str:
    """Run a bounded Podman control command and return its output."""
    try:
        result = subprocess.run(
            ["podman", *arguments],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=_CONTROL_TIMEOUT,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise IsolatedRunnerError(f"Podman {arguments[0]} could not complete") from exc
    if result.returncode:
        raise IsolatedRunnerError(f"Podman {arguments[0]} failed (exit {result.returncode})")
    return result.stdout.strip()


def _cleanup_failed_create(name: str, token: str) -> None:
    """Remove only a container bearing this run's unique ownership label."""
    try:
        exists = subprocess.run(
            ["podman", "container", "exists", name],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=_CONTROL_TIMEOUT,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise IsolatedRunnerError(f"Cannot verify container cleanup for {name}") from exc
    if exists.returncode == 1:
        return
    if exists.returncode != 0:
        raise IsolatedRunnerError(f"Cannot verify container cleanup for {name}")
    identity = _control(
        "inspect",
        "--format",
        '{{.Id}} {{index .Config.Labels "io.riskoutpost.run"}}',
        name,
    ).split()
    if len(identity) != 2 or not _CONTAINER_ID.fullmatch(identity[0]) or identity[1] != token:
        raise IsolatedRunnerError(f"Refusing to remove unowned container {name}")
    _control("rm", "--force", "--time", "0", identity[0])


def _verify_container(container: str) -> None:
    """Reject unexpected mounts, environment or privilege before executing tests."""
    try:
        details = json.loads(_control("inspect", "--format", "{{json .}}", container))
    except json.JSONDecodeError as exc:
        raise IsolatedRunnerError("Podman returned invalid container metadata") from exc
    if not isinstance(details, dict):
        raise IsolatedRunnerError("Podman returned invalid container metadata")
    config = details.get("Config")
    host = details.get("HostConfig")
    if not isinstance(config, dict) or not isinstance(host, dict):
        raise IsolatedRunnerError("Podman returned incomplete container metadata")
    environment = config.get("Env")
    if (
        details.get("Mounts") != []
        or not isinstance(environment, list)
        or not all(isinstance(item, str) for item in environment)
        or sorted(environment) != ["HOME=/tmp", "PYTHONDONTWRITEBYTECODE=1"]
        or config.get("User") != "65534:65534"
        or host.get("NetworkMode") != "none"
        or host.get("ReadonlyRootfs") is not True
        or host.get("Privileged") is not False
    ):
        raise IsolatedRunnerError("Podman container isolation did not match the required settings")


def run_isolated_tests(
    image: str, command: Sequence[str], *, timeout_seconds: int
) -> IsolatedTestResult:
    """Run a command in a disposable, offline container from a trusted local image."""
    if not _IMAGE_ID.fullmatch(image):
        raise ValueError("Image must be an immutable local sha256 image ID")
    if (
        not command
        or any(not isinstance(arg, str) or "\0" in arg for arg in command)
        or not command[0].startswith("/")
    ):
        raise ValueError("Command must contain an absolute executable and valid arguments")
    if type(timeout_seconds) is not int or not 1 <= timeout_seconds <= 3600:
        raise ValueError("Timeout must be an integer between 1 and 3600 seconds")
    if _control("info", "--format", "{{.Host.Security.Rootless}}") != "true":
        raise IsolatedRunnerError("Rootless Podman is required")

    token = uuid4().hex
    name = f"riskoutpost-test-{token}"
    try:
        container = _control(
            "create",
            "--name",
            name,
            f"--label=io.riskoutpost.run={token}",
            "--pull=never",
            "--network=none",
            "--pid=private",
            "--ipc=private",
            "--uts=private",
            "--cgroupns=private",
            "--unsetenv-all",
            "--http-proxy=false",
            "--read-only",
            "--read-only-tmpfs=false",
            "--image-volume=ignore",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--pids-limit=64",
            "--memory=512m",
            "--memory-swap=512m",
            "--cpus=1",
            "--user=65534:65534",
            "--tmpfs=/tmp:rw,nosuid,nodev,noexec,size=64m,mode=1777",
            "--env=HOME=/tmp",
            "--env=PYTHONDONTWRITEBYTECODE=1",
            f"--entrypoint={command[0]}",
            image,
            *command[1:],
        )
        if not _CONTAINER_ID.fullmatch(container):
            raise IsolatedRunnerError(f"Podman returned an invalid container ID for {name}")
    except IsolatedRunnerError as exc:
        _cleanup_failed_create(name, token)
        raise IsolatedRunnerError(
            f"Podman create failed for {name}; check for a delayed container"
        ) from exc
    try:
        _verify_container(container)
        try:
            result = subprocess.run(
                ["podman", "start", "--attach", container],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return IsolatedTestResult(status="timed_out")
        except OSError as exc:
            raise IsolatedRunnerError("Podman start could not be invoked") from exc
        state = _control("inspect", "--format", "{{.State.Status}} {{.State.ExitCode}}", container)
        if state != f"exited {result.returncode}":
            raise IsolatedRunnerError(f"Podman did not report a completed test for {container}")
        return IsolatedTestResult(
            status="passed" if result.returncode == 0 else "failed",
            exit_code=result.returncode,
        )
    finally:
        _control("rm", "--force", "--time", "0", container)
