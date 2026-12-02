"""Test GitHub Actions workflow configuration."""

import yaml  # type: ignore[import-untyped]


def test_riskoutpost_check_workflow_exists() -> None:
    """Test that the RiskOutpost check workflow file exists."""
    import pathlib

    workflow_file = pathlib.Path(".github/workflows/riskoutpost-check.yml")
    assert workflow_file.exists(), "riskoutpost-check.yml workflow not found"


def test_riskoutpost_check_workflow_yaml_valid() -> None:
    """Test that the workflow YAML is valid."""
    with open(".github/workflows/riskoutpost-check.yml", encoding="utf-8") as f:
        workflow = yaml.safe_load(f)
    
    assert workflow is not None, "Workflow YAML is empty"
    assert isinstance(workflow, dict), "Workflow YAML is not a valid dictionary"


def test_riskoutpost_check_workflow_structure() -> None:
    """Test that the workflow has required top-level keys."""
    with open(".github/workflows/riskoutpost-check.yml", encoding="utf-8") as f:
        workflow = yaml.safe_load(f)
    
    # Required keys (note: 'on' is parsed as True in YAML)
    assert "name" in workflow, "Workflow missing 'name' field"
    assert True in workflow, "Workflow missing 'on' (triggers) field"
    assert "permissions" in workflow, "Workflow missing 'permissions' field"
    assert "jobs" in workflow, "Workflow missing 'jobs' field"


def test_riskoutpost_check_workflow_name() -> None:
    """Test that the workflow has an appropriate name."""
    with open(".github/workflows/riskoutpost-check.yml", encoding="utf-8") as f:
        workflow = yaml.safe_load(f)
    
    assert workflow["name"] == "RiskOutpost Check"


def test_riskoutpost_check_workflow_triggers() -> None:
    """Test that the workflow triggers on PR events."""
    with open(".github/workflows/riskoutpost-check.yml", encoding="utf-8") as f:
        workflow = yaml.safe_load(f)
    
    # Note: YAML parses 'on' as True
    triggers = workflow[True]
    assert "pull_request" in triggers, "Workflow should trigger on pull_request"
    
    pull_request_config = triggers["pull_request"]
    assert isinstance(pull_request_config, dict), "pull_request config should be a dict"
    assert "types" in pull_request_config, "pull_request should specify event types"
    
    types = pull_request_config["types"]
    assert "opened" in types
    assert "synchronize" in types
    assert "reopened" in types


def test_riskoutpost_check_workflow_permissions() -> None:
    """Test that the workflow has appropriate permissions."""
    with open(".github/workflows/riskoutpost-check.yml", encoding="utf-8") as f:
        workflow = yaml.safe_load(f)
    
    permissions = workflow["permissions"]
    assert permissions.get("contents") == "read", "Should have read-only contents access"
    assert permissions.get("pull-requests") == "write", "Should have write access to pull requests"


def test_riskoutpost_check_workflow_has_main_job() -> None:
    """Test that the workflow has the riskoutpost-check job."""
    with open(".github/workflows/riskoutpost-check.yml", encoding="utf-8") as f:
        workflow = yaml.safe_load(f)
    
    jobs = workflow["jobs"]
    assert "riskoutpost-check" in jobs, "Workflow missing 'riskoutpost-check' job"


def test_riskoutpost_check_job_steps() -> None:
    """Test that the main job has required steps."""
    with open(".github/workflows/riskoutpost-check.yml", encoding="utf-8") as f:
        workflow = yaml.safe_load(f)
    
    job = workflow["jobs"]["riskoutpost-check"]
    steps = job.get("steps", [])
    
    # Extract step names for easier testing
    step_names = [step.get("name", "") for step in steps]
    
    assert len(steps) > 0, "Job should have at least one step"
    assert "Checkout repository" in step_names, "Should checkout the repository"
    assert "Set up Python" in step_names, "Should set up Python"
    assert "Install RiskOutpost" in step_names, "Should install RiskOutpost"
    assert "Run RiskOutpost check" in step_names, "Should run RiskOutpost check"


def test_riskoutpost_check_uses_actions_checkout() -> None:
    """Test that the workflow uses actions/checkout."""
    with open(".github/workflows/riskoutpost-check.yml", encoding="utf-8") as f:
        workflow = yaml.safe_load(f)
    
    steps = workflow["jobs"]["riskoutpost-check"]["steps"]
    checkout_step = next(
        (s for s in steps if s.get("name") == "Checkout repository"), None
    )
    
    assert checkout_step is not None, "Checkout step not found"
    assert "uses" in checkout_step
    assert "actions/checkout" in checkout_step["uses"]


def test_riskoutpost_check_uses_setup_python() -> None:
    """Test that the workflow uses actions/setup-python."""
    with open(".github/workflows/riskoutpost-check.yml", encoding="utf-8") as f:
        workflow = yaml.safe_load(f)
    
    steps = workflow["jobs"]["riskoutpost-check"]["steps"]
    setup_python_step = next(
        (s for s in steps if s.get("name") == "Set up Python"), None
    )
    
    assert setup_python_step is not None, "Setup Python step not found"
    assert "uses" in setup_python_step
    assert "actions/setup-python" in setup_python_step["uses"]
    
    # Check Python version
    with_config = setup_python_step.get("with", {})
    assert "python-version" in with_config
    assert with_config["python-version"] == "3.12"


def test_riskoutpost_check_installs_package() -> None:
    """Test that the workflow installs the RiskOutpost package."""
    with open(".github/workflows/riskoutpost-check.yml", encoding="utf-8") as f:
        workflow = yaml.safe_load(f)
    
    steps = workflow["jobs"]["riskoutpost-check"]["steps"]
    install_step = next(
        (s for s in steps if s.get("name") == "Install RiskOutpost"), None
    )
    
    assert install_step is not None, "Install step not found"
    assert "run" in install_step
    assert "pip install" in install_step["run"]


def test_riskoutpost_check_runs_cli() -> None:
    """Test that the workflow runs the RiskOutpost CLI check command."""
    with open(".github/workflows/riskoutpost-check.yml", encoding="utf-8") as f:
        workflow = yaml.safe_load(f)
    
    steps = workflow["jobs"]["riskoutpost-check"]["steps"]
    check_step = next(
        (s for s in steps if s.get("name") == "Run RiskOutpost check"), None
    )
    
    assert check_step is not None, "RiskOutpost check step not found"
    assert "run" in check_step
    assert "riskoutpost.cli" in check_step["run"]
    assert "--commit" in check_step["run"]
    assert "--json" in check_step["run"]


def test_riskoutpost_check_outputs_json() -> None:
    """Test that the check command outputs JSON."""
    with open(".github/workflows/riskoutpost-check.yml", encoding="utf-8") as f:
        workflow = yaml.safe_load(f)
    
    steps = workflow["jobs"]["riskoutpost-check"]["steps"]
    check_step = next(
        (s for s in steps if s.get("name") == "Run RiskOutpost check"), None
    )
    
    assert check_step is not None
    # Verify JSON output handling
    assert "id" in check_step, "Step should have an id for output capture"


def test_riskoutpost_check_handles_forked_prs() -> None:
    """Test that the workflow handles forked PRs correctly."""
    with open(".github/workflows/riskoutpost-check.yml", encoding="utf-8") as f:
        workflow = yaml.safe_load(f)
    
    steps = workflow["jobs"]["riskoutpost-check"]["steps"]
    base_step = next(
        (s for s in steps if s.get("name") == "Determine base commit"), None
    )
    
    assert base_step is not None, "Should have a step to determine base commit"
    # Check that it handles forked PRs by checking head.repo.full_name
    run_script = base_step.get("run", "")
    assert "pull_request.head.repo.full_name" in run_script


def test_github_actions_setup_documentation_exists() -> None:
    """Test that setup documentation exists."""
    import pathlib

    doc_file = pathlib.Path("docs/github-actions-setup.md")
    assert doc_file.exists(), "GitHub Actions setup documentation not found"


def test_github_actions_setup_documentation_has_sections() -> None:
    """Test that documentation covers required setup sections."""
    with open("docs/github-actions-setup.md", encoding="utf-8") as f:
        content = f.read()
    
    # Check for key sections
    assert "Setup" in content, "Should have Setup section"
    assert "Behavior" in content, "Should have Behavior section"
    assert "exit" in content.lower(), "Should document exit codes"
    assert "secret" in content.lower(), "Should document secrets handling"
    assert "forked" in content.lower(), "Should document forked PR support"
