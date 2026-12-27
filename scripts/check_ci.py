#!/usr/bin/env python3
"""Check distribution installs, runtime dependency floors, and CLI compatibility."""

import argparse
from importlib.metadata import requires
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from release_check import check_distributions, check_installations, project_fields

ROOT = Path(__file__).resolve().parents[1]


def run(command, cwd=ROOT):
    environment = {
        key: value
        for key, value in os.environ.items()
        if key not in {"PYTHONPATH", "PYTHONHOME", "VIRTUAL_ENV"}
    }
    subprocess.run(
        [str(value) for value in command], cwd=cwd, env=environment, check=True
    )


def runtime_pins(requirements):
    from packaging.requirements import Requirement
    from packaging.version import Version

    pins = []
    for value in requirements:
        requirement = Requirement(value)
        if requirement.marker and not requirement.marker.evaluate({"extra": ""}):
            continue
        floors = [
            item.version
            for item in requirement.specifier
            if item.operator in {">=", "=="}
        ]
        if not floors:
            raise ValueError(f"Missing inclusive dependency floor: {requirement}")
        floor = max(floors, key=Version)
        if floor not in requirement.specifier:
            raise ValueError(f"Invalid dependency floor: {requirement}")
        pins.append(f"{requirement.name}=={floor}")
    return pins


def minimum_dependencies():
    name, _ = project_fields((ROOT / "pyproject.toml").read_text())
    pins = runtime_pins(requires(name))
    # uv environments do not include pip by default.
    if (ROOT / ".venv" / "bin" / "python").resolve() == Path(sys.executable).resolve():
        run(["uv", "pip", "install", "--python", sys.executable, *pins])
        run(["uv", "pip", "check", "--python", sys.executable])
    else:
        run([sys.executable, "-m", "pip", "install", *pins])
        run([sys.executable, "-m", "pip", "check"])
    run([sys.executable, "-m", "pytest"])


def compatibility(counterpart):
    name, _ = project_fields((ROOT / "pyproject.toml").read_text())
    wheels = list((ROOT / "dist").glob("*.whl"))
    if len(wheels) != 1:
        raise ValueError("Build exactly one candidate wheel before compatibility tests")
    cli_root = ROOT if name == "uictlapi" else counterpart
    variants = ("minimum", "main") if name == "uictlapi" else ("candidate",)
    for variant in variants:
        with tempfile.TemporaryDirectory(prefix="cli-compatibility-") as temporary:
            work = Path(temporary)
            python = work / "venv" / "bin" / "python"
            run([sys.executable, "-m", "venv", work / "venv"], cwd=work)
            pip = [python, "-m", "pip", "--disable-pip-version-check", "install"]
            run([*pip, "pytest", "packaging"], cwd=work)
            if name == "uictlapi":
                run([*pip, wheels[0]], cwd=work)
                if variant == "minimum":
                    probe = (
                        "from importlib.metadata import requires; "
                        "from packaging.requirements import Requirement; "
                        "r=next(Requirement(x) for x in requires('uictlapi') "
                        "if Requirement(x).name == 'requests-unifi-auth'); "
                        "print(next(s.version for s in r.specifier "
                        "if s.operator == '>='))"
                    )
                    floor = subprocess.check_output(
                        [str(python), "-I", "-c", probe], cwd=work, text=True
                    ).strip()
                    run([*pip, f"requests-unifi-auth=={floor}"], cwd=work)
                else:
                    run([*pip, "--upgrade", counterpart], cwd=work)
            else:
                run([*pip, wheels[0], cli_root], cwd=work)
            run([python, "-m", "pip", "check"], cwd=work)
            run([python.parent / "uictlapi", "--help"], cwd=work)
            run(
                [
                    python,
                    "-m",
                    "pytest",
                    "--noconftest",
                    "-o",
                    "pythonpath=",
                    "-c",
                    cli_root / "pyproject.toml",
                    cli_root / "tests/test_cli.py",
                    cli_root / "tests/test_cli_transport.py",
                ],
                cwd=work,
            )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "command", choices=("distributions", "minimum", "compatibility")
    )
    parser.add_argument("--counterpart", type=Path)
    args = parser.parse_args()
    if args.command == "distributions":
        name, version = project_fields((ROOT / "pyproject.toml").read_text())
        release = {"package": name, "version": version}
        files = check_distributions(ROOT / "dist", release)
        check_installations(files, release)
    elif args.command == "minimum":
        minimum_dependencies()
    else:
        if args.counterpart is None:
            parser.error("compatibility requires --counterpart")
        compatibility(args.counterpart.resolve())


if __name__ == "__main__":
    main()
