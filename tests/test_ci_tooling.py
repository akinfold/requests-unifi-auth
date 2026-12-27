"""Protect dependency-floor selection and isolated CLI regression checks."""

import importlib.util
from pathlib import Path
import sys

import pytest

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"


@pytest.fixture
def ci(monkeypatch):
    monkeypatch.syspath_prepend(str(SCRIPTS))
    spec = importlib.util.spec_from_file_location("check_ci", SCRIPTS / "check_ci.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_runtime_floors_exclude_test_extras(ci):
    assert ci.runtime_pins(
        [
            "requests>=2.32.4",
            "click>=8,>=8.1,<9",
            'pytest>=7; extra == "test"',
            'platform-package>=1; python_version < "1"',
        ]
    ) == ["requests==2.32.4", "click==8.1"]


@pytest.mark.parametrize("value", ["requests", "requests>2", "requests>=3,!=3"])
def test_runtime_floors_reject_missing_or_excluded_versions(ci, value):
    with pytest.raises(ValueError):
        ci.runtime_pins([value])


@pytest.mark.parametrize("package", ["requests-unifi-auth", "uictlapi"])
def test_compatibility_runs_real_cli_tests_in_clean_environments(
    ci, tmp_path, monkeypatch, package
):
    root = tmp_path / "candidate"
    root.mkdir()
    (root / "pyproject.toml").write_text(
        f'[project]\nname = "{package}"\nversion = "0.3.0"\n'
    )
    (root / "dist").mkdir()
    wheel = root / "dist/candidate.whl"
    wheel.touch()
    counterpart = tmp_path / "counterpart"
    monkeypatch.setattr(ci, "ROOT", root)
    commands = []
    monkeypatch.setattr(ci, "run", lambda command, **kwargs: commands.append(command))
    monkeypatch.setattr(ci.subprocess, "check_output", lambda *a, **k: "0.3.0\n")
    ci.compatibility(counterpart)
    cli_root = root if package == "uictlapi" else counterpart
    test_commands = [
        command for command in commands if command[1:3] == ["-m", "pytest"]
    ]
    assert len(test_commands) == (2 if package == "uictlapi" else 1)
    for command in test_commands:
        assert "--noconftest" in command
        assert "pythonpath=" in command
        assert cli_root / "tests/test_cli.py" in command
        assert cli_root / "tests/test_cli_transport.py" in command
        assert str(command[0]) != sys.executable
    assert any(wheel in command for command in commands)
    assert any("check" in command for command in commands)
    assert any(Path(command[0]).name == "uictlapi" for command in commands)
    if package == "uictlapi":
        assert any("requests-unifi-auth==0.3.0" in command for command in commands)
        assert any(counterpart in command for command in commands)
    else:
        assert any(wheel in command and counterpart in command for command in commands)
