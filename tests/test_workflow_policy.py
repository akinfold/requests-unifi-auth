"""Protect runner routing and the boundary around publication credentials."""

from pathlib import Path
import re

import pytest

WORKFLOWS = Path(__file__).resolve().parents[1] / ".github/workflows"
pytestmark = pytest.mark.skipif(
    not WORKFLOWS.is_dir(),
    reason="GitHub workflows are not included in this source distribution.",
)
RUNNER_LABEL = "requests-auth-ephemeral"


def workflow(name):
    return (WORKFLOWS / name).read_text(encoding="utf-8")


def jobs(name):
    body = workflow(name).split("jobs:\n", 1)[1]
    return dict(re.findall(r"(?ms)^  ([\w-]+):\n(.*?)(?=^  [\w-]+:\n|\Z)", body))


def test_fork_pull_requests_use_hosted_runners():
    test_job = jobs("test.yml")["test"]
    routing = next(line for line in test_job.splitlines() if "runs-on:" in line)
    runners = f'["self-hosted", "linux", "x64", "{RUNNER_LABEL}"]'
    expected = (
        "    runs-on: ${{ fromJSON(github.event_name == 'pull_request' && "
        "github.event.pull_request.head.repo.full_name != github.repository && "
        "'[\"ubuntu-latest\"]' || "
        f"'{runners}') "
        "}}"
    )
    for job in jobs("test.yml").values():
        assert expected in job
    assert routing == expected
    assert "pull_request_target" not in workflow("test.yml")


def test_only_main_pushes_trigger_checks_without_skipping_pull_requests():
    events = workflow("test.yml").split("permissions:", 1)[0]
    assert "  push:\n    branches:\n      - main" in events
    assert "branches-ignore:" not in events
    assert "  pull_request:\n" in events
    assert "github.actor" not in workflow("test.yml")


def test_main_checks_do_not_publish_or_transfer_artifacts():
    text = workflow("test.yml")
    for forbidden in (
        "pages:",
        "id-token:",
        ": write",
        "upload-",
        "deploy-",
        "secrets.",
    ):
        assert forbidden not in text
    test_job = jobs("test.yml")["test"]
    assert 'python-version: ["3.10", "3.13", "3.15"]' in test_job
    assert "sys.version_info[:2]" in test_job
    assert 'version: "0.14.0"' in test_job
    assert '--python "$pythonLocation/bin/python"' in test_job
    assert test_job.count("python-version: ${{ matrix.python-version }}") == 1
    assert "sys.base_prefix" in test_job
    for command in ("pytest --cov", "ruff check .", "ruff format --check ."):
        assert command in test_job
    build = jobs("test.yml")["build"]
    assert "    if:" not in build
    assert "needs: test" in build
    assert RUNNER_LABEL in build
    assert "python -m build" in build
    assert "python -m build" in jobs("publish.yml")["build"]
    assert "scripts/check_ci.py distributions" in build
    assert "scripts/check_ci.py compatibility --counterpart .ci-counterpart" in build
    assert "ref: main" in build
    assert "persist-credentials: false" in build
    assert "scripts/check_ci.py minimum" in test_job
    assert "if: matrix.python-version == '3.10'" in test_job


def test_coverage_publication_is_manual_and_requires_successful_tests():
    text = workflow("coverage.yml")
    events = text.split("concurrency:", 1)[0]
    assert "  workflow_dispatch:" in events
    assert "default: false" in events
    for automatic_event in (
        "  push:",
        "  pull_request:",
        "  workflow_run:",
        "  schedule:",
    ):
        assert automatic_event not in events
    report = jobs("coverage.yml")["report"]
    assert "if: github.ref == 'refs/heads/main'" in report
    assert "continue-on-error" not in text
    assert "always()" not in text
    assert "pytest --cov" in report
    assert report.index("pytest --cov") < report.index("Build coverage badge")
    assert report.index("Build coverage badge") < report.index("Upload Pages artifact")
    deploy = jobs("coverage.yml")["deploy"]
    assert "needs: report" in deploy
    assert "if: github.ref == 'refs/heads/main' && inputs.publish" in deploy
    assert "runs-on: ubuntu-latest" in deploy
    assert "pages: write" in deploy
    assert "id-token: write" in deploy
    assert "checkout@" not in deploy


@pytest.mark.parametrize("path", sorted(WORKFLOWS.glob("*.yml")), ids=lambda p: p.name)
def test_self_hosted_jobs_have_no_publication_credentials(path):
    text = path.read_text(encoding="utf-8")
    global_settings = text.split("jobs:\n", 1)[0]
    assert "contents: read" in global_settings
    assert ": write" not in global_settings
    for job in jobs(path.name).values():
        if "self-hosted" in job:
            assert ": write" not in job
            assert "secrets." not in job
        if ": write" in job or "secrets." in job:
            assert "runs-on: ubuntu-latest" in job
            assert "self-hosted" not in job
