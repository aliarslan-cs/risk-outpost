"""Verify Podman test isolation and targeted cleanup."""

import json
import os
import subprocess
from uuid import UUID

import pytest

from riskoutpost import isolated_runner
from riskoutpost.isolated_runner import IsolatedRunnerError, run_isolated_tests

IMAGE = "sha256:" + "a" * 64
CONTAINER = "b" * 64
SAFE_INSPECT = json.dumps(
    {
        "Mounts": [],
        "Config": {"Env": ["HOME=/tmp", "PYTHONDONTWRITEBYTECODE=1"], "User": "65534:65534"},
        "HostConfig": {"NetworkMode": "none", "ReadonlyRootfs": True, "Privileged": False},
    }
)


@pytest.mark.parametrize(
    ("outcome", "expected", "exit_code"),
    [("passed", "passed", 0), ("failed", "failed", 7), ("timeout", "timed_out", None)],
)
def test_container_cleanup_and_security_options(
    monkeypatch: pytest.MonkeyPatch, outcome: str, expected: str, exit_code: int | None
) -> None:
    """Clean up exactly the created container after success, failure, or timeout."""
    calls: list[list[str]] = []

    def run(args: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        """Return synthetic Podman control and test results."""
        calls.append(args)
        operation = args[1]
        if operation == "info":
            return subprocess.CompletedProcess(args, 0, stdout="true\n")
        if operation == "create":
            return subprocess.CompletedProcess(args, 0, stdout=CONTAINER + "\n")
        if operation == "start":
            if outcome == "timeout":
                raise subprocess.TimeoutExpired(args, 1)
            return subprocess.CompletedProcess(args, exit_code or 0)
        if operation == "inspect":
            if "{{json .}}" in args:
                return subprocess.CompletedProcess(args, 0, stdout=SAFE_INSPECT)
            return subprocess.CompletedProcess(args, 0, stdout=f"exited {exit_code}\n")
        return subprocess.CompletedProcess(args, 0, stdout="")

    monkeypatch.setattr(subprocess, "run", run)
    result = run_isolated_tests(IMAGE, ["/usr/local/bin/python", "-c", "pass"], timeout_seconds=1)
    assert result.status == expected and result.exit_code == exit_code
    create = calls[1]
    assert {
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
        "--cpus=1",
        "--user=65534:65534",
    }.issubset(create)
    assert not any(arg.startswith(("--volume", "--mount", "--env-host")) for arg in create)
    assert calls[-1] == ["podman", "rm", "--force", "--time", "0", CONTAINER]


def test_cleanup_failure_is_not_reported_as_success(monkeypatch: pytest.MonkeyPatch) -> None:
    """Surface cleanup failures even when the test command passed."""

    def run(args: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        """Simulate a cleanup error after a successful command."""
        values = {
            "info": "true",
            "create": CONTAINER,
            "inspect": SAFE_INSPECT if "{{json .}}" in args else "exited 0",
        }
        return subprocess.CompletedProcess(
            args, 1 if args[1] == "rm" else 0, stdout=values.get(args[1], "")
        )

    monkeypatch.setattr(subprocess, "run", run)
    with pytest.raises(IsolatedRunnerError, match="Podman rm failed"):
        run_isolated_tests(IMAGE, ["/bin/true"], timeout_seconds=1)


@pytest.mark.parametrize("unsafe_setting", ["mount", "environment", "network"])
def test_unsafe_container_is_rejected_before_start(
    monkeypatch: pytest.MonkeyPatch, unsafe_setting: str
) -> None:
    """Refuse to start and clean up a container with unexpected isolation settings."""
    calls: list[list[str]] = []
    details = json.loads(SAFE_INSPECT)
    if unsafe_setting == "mount":
        details["Mounts"] = [{"Source": "host"}]
    elif unsafe_setting == "environment":
        details["Config"]["Env"].append("HOST_SECRET=fixture")
    else:
        details["HostConfig"]["NetworkMode"] = "host"

    def run(args: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        """Return metadata containing a host mount."""
        calls.append(args)
        values = {"info": "true", "create": CONTAINER, "inspect": json.dumps(details)}
        return subprocess.CompletedProcess(args, 0, stdout=values.get(args[1], ""))

    monkeypatch.setattr(subprocess, "run", run)
    with pytest.raises(IsolatedRunnerError, match="isolation"):
        run_isolated_tests(IMAGE, ["/bin/true"], timeout_seconds=1)
    assert not any(args[1] == "start" for args in calls)
    assert calls[-1] == ["podman", "rm", "--force", "--time", "0", CONTAINER]


def test_rootful_runtime_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    """Do not create a container when Podman is not rootless."""
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda args, **kwargs: subprocess.CompletedProcess(args, 0, stdout="false"),
    )
    with pytest.raises(IsolatedRunnerError, match="Rootless"):
        run_isolated_tests(IMAGE, ["/bin/true"], timeout_seconds=1)


@pytest.mark.parametrize("owned", [True, False])
def test_timed_out_create_cleans_up_only_owned_container(
    monkeypatch: pytest.MonkeyPatch, owned: bool
) -> None:
    """Resolve and clean an owned container after a create timeout."""
    token = UUID(int=1)
    calls: list[list[str]] = []

    def run(args: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        """Simulate a create timeout with a container appearing afterward."""
        calls.append(args)
        if args[1] == "create":
            raise subprocess.TimeoutExpired(args, 30)
        values = {
            "info": "true",
            "inspect": f"{CONTAINER} {token.hex if owned else 'other'}",
        }
        return subprocess.CompletedProcess(args, 0, stdout=values.get(args[1], ""))

    monkeypatch.setattr(isolated_runner, "uuid4", lambda: token)
    monkeypatch.setattr(subprocess, "run", run)
    with pytest.raises(IsolatedRunnerError, match="create failed|unowned"):
        run_isolated_tests(IMAGE, ["/bin/true"], timeout_seconds=1)
    removals = [args for args in calls if args[1] == "rm"]
    assert removals == ([["podman", "rm", "--force", "--time", "0", CONTAINER]] if owned else [])


@pytest.mark.parametrize(
    ("image", "command", "timeout"),
    [("latest", ["/bin/true"], 1), (IMAGE, ["relative"], 1), (IMAGE, ["/bin/true"], 0)],
)
def test_invalid_inputs_are_rejected(image: str, command: list[str], timeout: int) -> None:
    """Reject mutable images, relative commands, and unbounded timeouts."""
    with pytest.raises(ValueError):
        run_isolated_tests(image, command, timeout_seconds=timeout)


@pytest.mark.parametrize(
    ("script", "timeout", "status"),
    [
        (
            "import os,socket; "
            "assert os.getuid() != 0; "
            "assert 'RISKOUTPOST_TEST_SECRET' not in os.environ; "
            "assert not os.path.exists('/var/run/docker.sock'); "
            "assert not os.path.exists('/run/podman/podman.sock'); "
            "from pathlib import Path; "
            "root=next(line.split() for line in Path('/proc/mounts').read_text().splitlines() "
            "if line.split()[1] == '/'); "
            "assert 'ro' in root[3].split(','); "
            "Path('/tmp/riskoutpost-test').write_text('fixture'); "
            "assert Path('/sys/fs/cgroup/memory.max').read_text().strip() == '536870912'; "
            "assert Path('/sys/fs/cgroup/pids.max').read_text().strip() == '64'; "
            "quota,period=Path('/sys/fs/cgroup/cpu.max').read_text().split(); "
            "assert int(quota) == int(period); "
            "s=socket.socket(); s.settimeout(1); "
            "assert s.connect_ex(('192.0.2.1',80)) != 0",
            20,
            "passed",
        ),
        ("raise SystemExit(7)", 20, "failed"),
        ("import time; time.sleep(20)", 1, "timed_out"),
    ],
)
def test_live_podman_isolation_and_cleanup(
    monkeypatch: pytest.MonkeyPatch, script: str, timeout: int, status: str
) -> None:
    """Exercise an explicitly supplied local image without project or secret mounts."""
    image = os.environ.get("RISKOUTPOST_TEST_PODMAN_IMAGE")
    if not image:
        pytest.skip("Set RISKOUTPOST_TEST_PODMAN_IMAGE to a trusted local image ID")
    monkeypatch.setenv("RISKOUTPOST_TEST_SECRET", "synthetic-fixture")
    original_run = subprocess.run
    containers: list[str] = []

    def track(args: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        """Record the exact container ID returned by the real Podman runtime."""
        result = original_run(args, **kwargs)
        if args[:2] == ["podman", "create"] and result.returncode == 0:
            containers.append(result.stdout.strip())
        return result

    monkeypatch.setattr(subprocess, "run", track)
    result = run_isolated_tests(
        image, ["/usr/local/bin/python", "-c", script], timeout_seconds=timeout
    )
    assert result.status == status
    assert len(containers) == 1
    assert (
        original_run(["podman", "container", "exists", containers[0]], check=False).returncode == 1
    )


def test_live_podman_cleans_up_after_create_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    """Resolve and remove the created container when the create client times out."""
    image = os.environ.get("RISKOUTPOST_TEST_PODMAN_IMAGE")
    if not image:
        pytest.skip("Set RISKOUTPOST_TEST_PODMAN_IMAGE to a trusted local image ID")
    original_run = subprocess.run
    containers: list[str] = []

    def interrupted(args: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        """Simulate a lost create response after the container was created."""
        result = original_run(args, **kwargs)
        if args[:2] == ["podman", "create"] and result.returncode == 0:
            containers.append(result.stdout.strip())
            raise subprocess.TimeoutExpired(args, 30)
        return result

    monkeypatch.setattr(subprocess, "run", interrupted)
    with pytest.raises(IsolatedRunnerError, match="create failed"):
        run_isolated_tests(image, ["/usr/local/bin/python", "-c", "pass"], timeout_seconds=20)
    assert len(containers) == 1
    assert (
        original_run(["podman", "container", "exists", containers[0]], check=False).returncode == 1
    )
