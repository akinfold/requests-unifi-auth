#!/usr/bin/env python3
"""Check release inputs and accepted files without importing the project.

The recovery command only prints a plan. Its observed JSON must contain a
manually verified tag_commit (null if absent) and pypi_files mapping filenames
to the SHA256 values returned by PyPI. It never writes refs or publishes files.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import tarfile
import zipfile
from email.parser import BytesParser
from pathlib import Path

VERSION = r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
ROOT = Path(__file__).resolve().parents[1]


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def normalized(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def project_fields(text: str) -> tuple[str, str]:
    section = re.search(r"(?ms)^\[project\]\s*\n(.*?)(?=^\[|\Z)", text)
    require(section is not None, "Missing project section")
    fields = []
    for key in ("name", "version"):
        values = re.findall(rf"(?m)^{key}\s*=\s*(.+)$", section[1])
        require(len(values) == 1, f"Expected one project {key}")
        value = ast.literal_eval(values[0])
        require(isinstance(value, str), f"Invalid project {key}")
        fields.append(value)
    require(re.fullmatch(VERSION, fields[1]) is not None, "Invalid project version")
    return fields[0], fields[1]


def module_version(text: str) -> str:
    values = [
        node.value
        for node in ast.parse(text).body
        if isinstance(node, ast.Assign)
        and any(isinstance(t, ast.Name) and t.id == "__version__" for t in node.targets)
    ]
    require(len(values) == 1, "Expected one module __version__")
    value = ast.literal_eval(values[0])
    require(isinstance(value, str), "Invalid module version")
    return value


def git(*args: str) -> str:
    return subprocess.check_output(
        ["git", *args], cwd=ROOT, text=True, stderr=subprocess.PIPE
    ).strip()


def check_source(ref: str, commit: str) -> dict:
    require(re.fullmatch(rf"refs/tags/v{VERSION}", ref) is not None, "Use a vX.Y.Z tag")
    require(re.fullmatch(r"[0-9a-f]{40}", commit) is not None, "Invalid release commit")
    tag = ref.removeprefix("refs/tags/")
    require(git("rev-parse", "HEAD") == commit, "Checkout differs from release commit")
    require(git("rev-parse", f"{ref}^{{commit}}") == commit, "Tag points elsewhere")
    subprocess.run(
        ["git", "merge-base", "--is-ancestor", commit, "refs/remotes/origin/main"],
        cwd=ROOT,
        check=True,
    )
    require(not git("diff", "HEAD", "--", "pyproject.toml", "src"), "Modified sources")
    name, version = project_fields((ROOT / "pyproject.toml").read_text())
    init = ROOT / "src" / name.replace("-", "_") / "__init__.py"
    require(module_version(init.read_text()) == version, "Module version differs")
    require(tag == f"v{version}", "Tag differs from package version")
    return {"package": name, "version": version, "tag": tag, "commit": commit}


def check_metadata(data: bytes, release: dict) -> None:
    metadata = BytesParser().parsebytes(data)
    names = metadata.get_all("Name", [])
    require(
        len(names) == 1 and normalized(names[0]) == normalized(release["package"]),
        "Distribution package name differs",
    )
    require(
        metadata.get_all("Version") == [release["version"]], "Package version differs"
    )


def check_distributions(dist: Path, release: dict) -> list[Path]:
    files = sorted(dist.iterdir())
    require(len(files) == 2, "Expected exactly one wheel and one sdist")
    wheels = [p for p in files if p.suffix == ".whl"]
    sdists = [p for p in files if p.name.endswith(".tar.gz")]
    require(len(wheels) == len(sdists) == 1, "Expected a wheel and an sdist")
    require(all(p.is_file() and not p.is_symlink() for p in files), "Invalid artifact")
    wheel_parts = wheels[0].name.removesuffix(".whl").split("-")
    require(
        len(wheel_parts) in (5, 6)
        and normalized(wheel_parts[0]) == normalized(release["package"])
        and wheel_parts[1] == release["version"],
        "Wheel filename differs from the release",
    )
    suffix = f"-{release['version']}.tar.gz"
    require(
        sdists[0].name.endswith(suffix)
        and normalized(sdists[0].name.removesuffix(suffix))
        == normalized(release["package"]),
        "Sdist filename differs from the release",
    )
    module = release["package"].replace("-", "_")
    with zipfile.ZipFile(wheels[0]) as archive:
        entries = [n for n in archive.namelist() if n.endswith(".dist-info/METADATA")]
        require(len(entries) == 1, "Expected one wheel metadata file")
        check_metadata(archive.read(entries[0]), release)
        require(
            module_version(archive.read(f"{module}/__init__.py").decode())
            == release["version"],
            "Wheel module version differs",
        )
    with tarfile.open(sdists[0], "r:gz") as archive:
        roots = {n.name.split("/")[0] for n in archive.getmembers()}
        require(len(roots) == 1, "Expected one sdist root")
        root = roots.pop()
        require(root == sdists[0].name.removesuffix(".tar.gz"), "Sdist root differs")
        for path, kind in (
            (f"{root}/PKG-INFO", "metadata"),
            (f"{root}/pyproject.toml", "project"),
            (f"{root}/src/{module}/__init__.py", "module"),
        ):
            entries = [n for n in archive.getmembers() if n.name == path]
            require(len(entries) == 1 and entries[0].isfile(), "Invalid sdist entry")
            with archive.extractfile(entries[0]) as member:
                data = member.read()
            if kind == "metadata":
                check_metadata(data, release)
            elif kind == "project":
                require(
                    project_fields(data.decode())
                    == (release["package"], release["version"]),
                    "Sdist project version differs",
                )
            else:
                require(
                    module_version(data.decode()) == release["version"],
                    "Sdist module version differs",
                )
    return files


def digest(path: Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(block)
    return value.hexdigest()


def accepted_files(manifest: dict, dist: Path) -> list[Path]:
    files = check_distributions(dist, manifest)
    require(
        {p.name: digest(p) for p in files} == manifest["files"],
        "Accepted distribution files changed",
    )
    return files


def check_installations(files: list[Path], release: dict) -> None:
    """Install each accepted distribution in a separate environment outside the source."""
    environment = {
        key: value
        for key, value in os.environ.items()
        if key not in {"PYTHONPATH", "PYTHONHOME", "VIRTUAL_ENV"}
    }
    probe = """
import importlib
from importlib.metadata import version
from pathlib import Path
import sys
package, expected = sys.argv[1:]
module = importlib.import_module(package.replace('-', '_'))
if version(package) != expected or module.__version__ != expected:
    raise SystemExit('Installed package version differs')
if not Path(module.__file__).resolve().is_relative_to(Path(sys.prefix).resolve()):
    raise SystemExit('Imported package is outside the clean environment')
"""
    for artifact in files:
        with tempfile.TemporaryDirectory(prefix="release-install-") as temporary:
            work = Path(temporary)
            python = work / "venv" / "bin" / "python"

            def run(command: list[str]) -> None:
                subprocess.run(command, cwd=work, env=environment, check=True)

            run([sys.executable, "-I", "-m", "venv", str(work / "venv")])
            run(
                [
                    str(python),
                    "-I",
                    "-m",
                    "pip",
                    "--disable-pip-version-check",
                    "--no-cache-dir",
                    "install",
                    str(artifact.resolve()),
                ]
            )
            run([str(python), "-I", "-m", "pip", "check"])
            run(
                [str(python), "-I", "-c", probe, release["package"], release["version"]]
            )
            if normalized(release["package"]) == "uictlapi":
                run([str(python.parent / "uictlapi"), "--help"])


def recovery_plan(manifest: dict, observed: dict) -> dict:
    require(
        re.fullmatch(VERSION, manifest["version"]) is not None
        and manifest["tag"] == f"v{manifest['version']}"
        and re.fullmatch(r"[0-9a-f]{40}", manifest["commit"]) is not None,
        "Invalid release identity",
    )
    tag_commit = observed["tag_commit"]
    require(tag_commit in (None, manifest["commit"]), "Existing tag points elsewhere")
    published = observed["pypi_files"]
    require(isinstance(published, dict), "Invalid observed PyPI files")
    require(
        published.items() <= manifest["files"].items(),
        "Published files differ from the accepted build",
    )
    require(tag_commit is not None or not published, "Published release has no tag")
    return {
        "create_tag": tag_commit is None,
        "tag": manifest["tag"],
        "commit": manifest["commit"],
        "pypi_upload": sorted(manifest["files"].keys() - published.keys()),
        "next": "Verify Docker digests and GitHub assets before completing missing steps.",
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "command", choices=("source", "artifacts", "verify", "recovery")
    )
    parser.add_argument("--ref", default=os.environ.get("GITHUB_REF", ""))
    parser.add_argument("--commit", default=os.environ.get("GITHUB_SHA", ""))
    parser.add_argument("--directory", type=Path, default=Path("release"))
    parser.add_argument("--observed", type=Path)
    parser.add_argument(
        "--install",
        action="store_true",
        help="Test isolated installations after verification",
    )
    args = parser.parse_args()
    if args.command == "source":
        release = check_source(args.ref, args.commit)
        print(json.dumps(release, sort_keys=True))
        if output := os.environ.get("GITHUB_OUTPUT"):
            with open(output, "a") as stream:
                stream.write(f"version={release['version']}\n")
        return
    manifest_path = args.directory / "manifest.json"
    dist = args.directory / "dist"
    if args.command == "artifacts":
        release = check_source(args.ref, args.commit)
        files = check_distributions(dist, release)
        release["files"] = {p.name: digest(p) for p in files}
        manifest_path.write_text(json.dumps(release, indent=2, sort_keys=True) + "\n")
        return
    manifest = json.loads(manifest_path.read_text())
    files = accepted_files(manifest, dist)
    if args.command == "verify":
        require(
            {k: manifest[k] for k in ("package", "version", "tag", "commit")}
            == check_source(args.ref, args.commit),
            "Manifest differs from the release source",
        )
        if args.install:
            check_installations(files, manifest)
    else:
        require(
            args.observed is not None, "Supply --observed with verified remote state"
        )
        observed = json.loads(args.observed.read_text())
        print(json.dumps(recovery_plan(manifest, observed), indent=2))


if __name__ == "__main__":
    main()
