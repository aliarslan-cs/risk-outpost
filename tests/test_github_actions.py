"""Test GitHub Actions composite action configuration."""

import yaml  # type: ignore[import-untyped]


def test_composite_action_exists() -> None:
    """Test that the composite action file exists."""
    import pathlib

    action_file = pathlib.Path(".github/actions/riskoutpost-check/action.yml")
    assert action_file.exists(), "action.yml composite action not found"


def test_composite_action_yaml_valid() -> None:
    """Test that the action YAML is valid."""
    with open(".github/actions/riskoutpost-check/action.yml", encoding="utf-8") as f:
        action = yaml.safe_load(f)
    
    assert action is not None, "Action YAML is empty"
    assert isinstance(action, dict), "Action YAML is not a valid dictionary"


def test_composite_action_structure() -> None:
    """Test that the action has required top-level keys."""
    with open(".github/actions/riskoutpost-check/action.yml", encoding="utf-8") as f:
        action = yaml.safe_load(f)
    
    # Required keys for a composite action
    assert "name" in action, "Action missing 'name' field"
    assert "description" in action, "Action missing 'description' field"
    assert "inputs" in action, "Action missing 'inputs' field"
    assert "outputs" in action, "Action missing 'outputs' field"
    assert "runs" in action, "Action missing 'runs' field"


def test_composite_action_name() -> None:
    """Test that the action has an appropriate name."""
    with open(".github/actions/riskoutpost-check/action.yml", encoding="utf-8") as f:
        action = yaml.safe_load(f)
    
    assert "RiskOutpost" in action["name"]
    assert "Dependency" in action["name"] or "Check" in action["name"]


def test_composite_action_runs_configuration() -> None:
    """Test that the action is configured as a composite action."""
    with open(".github/actions/riskoutpost-check/action.yml", encoding="utf-8") as f:
        action = yaml.safe_load(f)
    
    runs = action["runs"]
    assert runs.get("using") == "composite", "Action should use 'composite' runner"
    assert "steps" in runs, "Composite action must have steps"
    assert len(runs["steps"]) > 0, "Composite action should have at least one step"


def test_composite_action_required_inputs() -> None:
    """Test that required inputs are defined."""
    with open(".github/actions/riskoutpost-check/action.yml", encoding="utf-8") as f:
        action = yaml.safe_load(f)
    
    inputs = action["inputs"]
    
    # Required inputs
    assert "commit" in inputs, "Missing required 'commit' input"
    assert inputs["commit"].get("required") is True, "'commit' should be required"
    
    # Optional inputs with sensible defaults
    assert "repository" in inputs
    assert inputs["repository"].get("default") == "."
    
    assert "ecosystem" in inputs
    assert inputs["ecosystem"].get("default") == "PyPI"


def test_composite_action_outputs() -> None:
    """Test that action defines expected outputs."""
    with open(".github/actions/riskoutpost-check/action.yml", encoding="utf-8") as f:
        action = yaml.safe_load(f)
    
    outputs = action["outputs"]
    
    # Expected outputs
    assert "status" in outputs, "Missing 'status' output"
    assert "report" in outputs, "Missing 'report' output"
    
    # Outputs should have descriptions
    assert outputs["status"].get("description"), "status output should have description"
    assert outputs["report"].get("description"), "report output should have description"


def test_composite_action_steps() -> None:
    """Test that the action has required steps."""
    with open(".github/actions/riskoutpost-check/action.yml", encoding="utf-8") as f:
        action = yaml.safe_load(f)
    
    steps = action["runs"]["steps"]
    step_names = [step.get("name", "") for step in steps]
    
    assert "Set up Python" in step_names, "Should set up Python"
    assert any("Install" in name for name in step_names), "Should install RiskOutpost"
    assert any("Run" in name for name in step_names), "Should run the check"


def test_composite_action_installs_from_git() -> None:
    """Test that the action installs RiskOutpost from git."""
    with open(".github/actions/riskoutpost-check/action.yml", encoding="utf-8") as f:
        action = yaml.safe_load(f)
    
    steps = action["runs"]["steps"]
    install_step = next(
        (s for s in steps if "Install" in s.get("name", "")), None
    )
    
    assert install_step is not None, "Install step not found"
    assert "run" in install_step
    assert "git+" in install_step["run"], "Should install from git repository"
    assert "github.repository" in install_step["run"]


def test_composite_action_runs_cli() -> None:
    """Test that the action runs the RiskOutpost CLI."""
    with open(".github/actions/riskoutpost-check/action.yml", encoding="utf-8") as f:
        action = yaml.safe_load(f)
    
    steps = action["runs"]["steps"]
    check_step = next(
        (
            s
            for s in steps
            if "Run" in s.get("name", "") and "RiskOutpost" in s.get("name", "")
        ),
        None,
    )
    
    assert check_step is not None, "RiskOutpost check step not found"
    assert "run" in check_step
    assert "riskoutpost.cli" in check_step["run"]
    assert "--commit" in check_step["run"]


def test_composite_action_outputs_values() -> None:
    """Test that action steps produce the declared outputs."""
    with open(".github/actions/riskoutpost-check/action.yml", encoding="utf-8") as f:
        action = yaml.safe_load(f)
    
    steps = action["runs"]["steps"]
    check_step = next(
        (s for s in steps if "Run" in s.get("name", "")), None
    )
    
    assert check_step is not None
    # Verify the step has an ID for output capture
    assert check_step.get("id"), "Check step should have an ID"
    
    outputs = action["outputs"]
    # Verify outputs reference the step outputs
    assert "${{ steps" in outputs["status"]["value"]
    assert "${{ steps" in outputs["report"]["value"]


def test_github_actions_documentation_updated() -> None:
    """Test that documentation covers composite action usage."""
    with open("docs/github-actions-setup.md", encoding="utf-8") as f:
        content = f.read()
    
    assert "composite action" in content.lower()
    assert "Quick Start" in content
    assert "Example Workflow" in content
    assert "uses: aliarslan-cs/risk-outpost/.github/actions/riskoutpost-check" in content


def test_documentation_mentions_future_plans() -> None:
    """Test that documentation mentions Docker and PyPI future plans."""
    with open("docs/github-actions-setup.md", encoding="utf-8") as f:
        content = f.read()
    
    assert "Docker" in content, "Should mention Docker distribution plans"
    assert "PyPI" in content, "Should mention PyPI distribution plans"
    assert "Future" in content.lower() or "planned" in content.lower()


def test_documentation_includes_inputs_and_outputs() -> None:
    """Test that documentation explains action inputs and outputs."""
    with open("docs/github-actions-setup.md", encoding="utf-8") as f:
        content = f.read()
    
    assert "Inputs" in content
    assert "Outputs" in content
    assert "commit" in content
    assert "status" in content
    assert "report" in content

