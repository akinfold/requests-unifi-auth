#!/usr/bin/env python3
"""Validate a local version proposal before it is offered for manual review."""

from __future__ import annotations

import argparse
import json
import re
import subprocess
from pathlib import Path

from release_check import ROOT, digest, git, module_version, project_fields, require


def check_version_patch(part: str) -> dict:
    original_project = subprocess.check_output(
        ["git", "show", "HEAD:pyproject.toml"], cwd=ROOT, text=True
    )
    name, previous = project_fields(original_project)
    init_path = f"src/{name.replace('-', '_')}/__init__.py"
    original_init = subprocess.check_output(
        ["git", "show", f"HEAD:{init_path}"], cwd=ROOT, text=True
    )
    require(module_version(original_init) == previous, "Original versions differ")
    pieces = list(map(int, previous.split(".")))
    index = ("major", "minor", "patch").index(part)
    pieces[index] += 1
    pieces[index + 1 :] = [0] * (2 - index)
    current = ".".join(map(str, pieces))
    require(
        set(git("diff", "--name-only", "HEAD").splitlines())
        == {"pyproject.toml", init_path},
        "Version proposal changed unexpected files",
    )
    for path, before, keys in (
        ("pyproject.toml", original_project, ("version", "current_version")),
        (init_path, original_init, ("__version__",)),
    ):
        expected = before
        for key in keys:
            pattern = rf"(?m)^({key}\s*=\s*[\"\']){re.escape(previous)}([\"\'])"
            expected, count = re.subn(pattern, rf"\g<1>{current}\g<2>", expected)
            require(count == 1, f"Expected one {key} assignment")
        require((ROOT / path).read_text() == expected, "Unexpected version edits")
    return {
        "base_commit": git("rev-parse", "HEAD"),
        "previous": previous,
        "version": current,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("part", choices=("major", "minor", "patch"))
    args = parser.parse_args()
    proposal = check_version_patch(args.part)
    patch = Path("version.patch")
    patch.write_text(git("diff", "--binary", "HEAD") + "\n")
    proposal["patch_sha256"] = digest(patch)
    Path("version.json").write_text(
        json.dumps(proposal, indent=2, sort_keys=True) + "\n"
    )
    print(
        "Review version.patch at base_commit, apply it on a branch, and open a pull request."
    )
    print("This workflow does not commit, push, tag, or publish.")


if __name__ == "__main__":
    main()
