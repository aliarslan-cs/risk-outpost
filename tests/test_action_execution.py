"""Exercise the composite action's shell with an offline CLI stand-in."""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml  # type: ignore[import-untyped]


def _bash() -> str:
    """Find Git Bash on Windows or the system Bash elsewhere."""
    if os.name == "nt":
        git = shutil.which("git")
        if git is None:
            pytest.skip("Git Bash is unavailable")
        bash = Path(git).parent.parent / "bin" / "bash.exe"
        if not bash.is_file():
            pytest.skip("Git Bash is unavailable")
        return str(bash)
    bash = shutil.which("bash")
    if bash is None:
        pytest.skip("Bash is unavailable")
    return bash


@pytest.mark.parametrize(
    ("status", "code"), [("PASS", 0), ("WARN", 0), ("BLOCK", 3), ("UNKNOWN", 2)]
)
def test_action_preserves_cli_result_and_literal_directory(
    tmp_path: Path, status: str, code: int
) -> None:
    """Preserve real exit semantics and treat shell metacharacters as literal path input."""
    action = yaml.safe_load(
        Path(".github/actions/riskoutpost-check/action.yml").read_text(encoding="utf-8")
    )
    run = next(step for step in action["runs"]["steps"] if step.get("id") == "riskoutpost")
    fakebin = tmp_path / "bin"
    fakebin.mkdir()
    shim = fakebin / "python"
    shim.write_text(
        "#!/usr/bin/env bash\n"
        'if [ "$1" = "-m" ]; then\n'
        '  printf "%s\\n" "$@" > "$ARG_LOG"\n'
        '  printf "%s" "$FAKE_REPORT"\n'
        '  exit "$FAKE_CODE"\n'
        "fi\n"
        'exec "$REAL_PYTHON" "$@"\n',
        encoding="utf-8",
    )
    shim.chmod(0o755)
    output = tmp_path / "output"
    argument_log = tmp_path / "args"
    directory = "./my project;$(echo injected)"
    report = {"schema_version": "1.0", "decision": {"status": status, "reasons": []}}
    env = {
        **os.environ,
        "PATH": f"{fakebin}{os.pathsep}{os.environ['PATH']}",
        "REAL_PYTHON": sys.executable,
        "RUNNER_TEMP": str(tmp_path),
        "GITHUB_OUTPUT": str(output),
        "ARG_LOG": str(argument_log),
        "FAKE_REPORT": "error: invalid input"
        if status == "UNKNOWN"
        else json.dumps(report, indent=2),
        "FAKE_CODE": str(code),
        "RO_DIRECTORY": directory,
        "RO_REPOSITORY": "",
        "RO_COMMIT": "",
        "RO_ECOSYSTEM": "PyPI",
        "RO_MANIFEST": "",
        "RO_POLICY": "",
        "RO_WHEELHOUSE": "./wheels with spaces;$(echo injected)",
        "RO_PYTHON_VERSION": "3.8.12",
        "RO_PROPOSED": "",
        "RO_JSON_OUTPUT": "true",
    }
    result = subprocess.run(
        [_bash(), "-e", "-c", run["run"]], env=env, text=True, capture_output=True
    )
    assert result.returncode == 0, result.stderr
    assert directory in argument_log.read_text(encoding="utf-8").splitlines()
    assert env["RO_WHEELHOUSE"] in argument_log.read_text(encoding="utf-8").splitlines()
    assert ["--python-version", "3.8.12"] == argument_log.read_text(
        encoding="utf-8"
    ).splitlines()[-2:]
    outputs = output.read_text(encoding="utf-8")
    assert f"status={status}\n" in outputs
    assert f"exit_code={code}\n" in outputs
    assert ("report<<" in outputs) == (status != "UNKNOWN")
    assert ("report_path=" in outputs) == (status != "UNKNOWN")

    enforce = next(
        step for step in action["runs"]["steps"] if step["name"] == "Enforce RiskOutpost result"
    )
    enforcement = subprocess.run(
        [_bash(), "-e", "-c", enforce["run"]],
        env={**env, "RO_EXIT_CODE": str(code)},
        capture_output=True,
    )
    assert enforcement.returncode == code


def test_action_uploads_valid_report_and_never_ignores_failures() -> None:
    """Keep report upload before enforcement and do not mask check failures."""
    action = yaml.safe_load(
        Path(".github/actions/riskoutpost-check/action.yml").read_text(encoding="utf-8")
    )
    steps = action["runs"]["steps"]
    check = next(step for step in steps if step.get("id") == "riskoutpost")
    upload = next(
        step for step in steps if step.get("uses", "").startswith("actions/upload-artifact@")
    )
    enforce = next(step for step in steps if step.get("name") == "Enforce RiskOutpost result")
    assert not check.get("continue-on-error")
    assert "report_path" in upload["if"]
    assert steps.index(check) < steps.index(upload) < steps.index(enforce)
    assert enforce["if"] == "always()"
