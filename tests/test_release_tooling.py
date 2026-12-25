"""Exercise release rejection and recovery using synthetic packages and local Git."""

from __future__ import annotations

import importlib.util
import io
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"


@pytest.fixture
def release_mod(monkeypatch):
    spec = importlib.util.spec_from_file_location(
        "release_check", SCRIPTS / "release_check.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.setitem(sys.modules, "release_check", module)
    return module


@pytest.fixture
def repository(tmp_path, monkeypatch, release_mod):
    root = tmp_path / "repo"
    root.mkdir()
    monkeypatch.setattr(release_mod, "ROOT", root)
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", "/dev/null")

    def git(*args):
        return subprocess.check_output(["git", *args], cwd=root, text=True).strip()

    git("init", "-b", "main")
    git("config", "user.name", "Release test")
    git("config", "user.email", "release@example.invalid")
    (root / "pyproject.toml").write_text(
        '[project]\nname = "sample-package"\nversion = "1.2.3"\n'
        '[tool.bumpversion]\ncurrent_version = "1.2.3"\n'
    )
    module = root / "src/sample_package"
    module.mkdir(parents=True)
    (module / "__init__.py").write_text('__version__ = "1.2.3"\n')
    git("add", ".")
    git("commit", "-m", "Add synthetic package")
    sha = git("rev-parse", "HEAD")
    git("update-ref", "refs/remotes/origin/main", sha)
    git("tag", "v1.2.3")
    return root, git, sha


def test_source_accepts_matching_release(repository, release_mod):
    _, _, sha = repository
    assert release_mod.check_source("refs/tags/v1.2.3", sha)["version"] == "1.2.3"


@pytest.mark.parametrize(
    "ref", ["refs/heads/main", "refs/tags/v1.2.3rc1", "refs/tags/v01.2.3"]
)
def test_source_rejects_nonrelease_refs(repository, release_mod, ref):
    with pytest.raises(ValueError, match="tag"):
        release_mod.check_source(ref, repository[2])


def test_source_rejects_different_tag_version(repository, release_mod):
    _, git, sha = repository
    git("tag", "v1.2.4")
    with pytest.raises(ValueError, match="Tag differs"):
        release_mod.check_source("refs/tags/v1.2.4", sha)


def test_source_rejects_tag_on_another_commit(repository, release_mod):
    root, git, sha = repository
    (root / "note").write_text("another commit\n")
    git("add", "note")
    git("commit", "-m", "Add another synthetic commit")
    with pytest.raises(ValueError, match="Checkout differs"):
        release_mod.check_source("refs/tags/v1.2.3", sha)


def test_source_rejects_commit_outside_main(repository, release_mod):
    root, git, _ = repository
    (root / "note").write_text("unmerged commit\n")
    git("add", "note")
    git("commit", "-m", "Add an unmerged synthetic commit")
    sha = git("rev-parse", "HEAD")
    git("tag", "-f", "v1.2.3")
    with pytest.raises(subprocess.CalledProcessError):
        release_mod.check_source("refs/tags/v1.2.3", sha)


def make_distributions(
    tmp_path, *, wheel_version="1.2.3", sdist_version="1.2.3", module_version=None
):
    dist = tmp_path / "dist"
    dist.mkdir()
    wheel = dist / "sample_package-1.2.3-py3-none-any.whl"
    with zipfile.ZipFile(wheel, "w") as archive:
        archive.writestr(
            "sample_package-1.2.3.dist-info/METADATA",
            f"Name: sample-package\nVersion: {wheel_version}\n",
        )
        archive.writestr(
            "sample_package/__init__.py",
            f'__version__ = "{module_version or wheel_version}"\n',
        )
    with tarfile.open(dist / "sample_package-1.2.3.tar.gz", "w:gz") as archive:
        members = {
            "PKG-INFO": f"Name: sample-package\nVersion: {sdist_version}\n",
            "pyproject.toml": f'[project]\nname = "sample-package"\nversion = "{sdist_version}"\n',
            "src/sample_package/__init__.py": f'__version__ = "{sdist_version}"\n',
        }
        for path, text in members.items():
            data = text.encode()
            member = tarfile.TarInfo(f"sample_package-1.2.3/{path}")
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
    return dist


def release_manifest():
    return {
        "package": "sample-package",
        "version": "1.2.3",
        "tag": "v1.2.3",
        "commit": "a" * 40,
    }


def test_distribution_versions_match(tmp_path, release_mod):
    dist = make_distributions(tmp_path)
    assert len(release_mod.check_distributions(dist, release_manifest())) == 2


@pytest.mark.parametrize(
    "override",
    [
        {"wheel_version": "1.2.4"},
        {"sdist_version": "1.2.4"},
        {"module_version": "1.2.4"},
    ],
)
def test_distribution_version_mismatch_is_rejected(tmp_path, release_mod, override):
    dist = make_distributions(tmp_path, **override)
    with pytest.raises(ValueError, match="version differs"):
        release_mod.check_distributions(dist, release_manifest())


def test_changed_accepted_file_is_rejected(tmp_path, release_mod):
    dist = make_distributions(tmp_path)
    manifest = release_manifest()
    manifest["files"] = {p.name: release_mod.digest(p) for p in dist.iterdir()}
    release_mod.accepted_files(manifest, dist)
    wheel = next(dist.glob("*.whl"))
    with zipfile.ZipFile(wheel, "a") as archive:
        archive.writestr("extra.txt", "changed after acceptance")
    with pytest.raises(ValueError, match="changed"):
        release_mod.accepted_files(manifest, dist)


def test_missing_accepted_build_blocks_recovery(tmp_path, release_mod):
    dist = make_distributions(tmp_path)
    manifest = release_manifest()
    manifest["files"] = {p.name: release_mod.digest(p) for p in dist.iterdir()}
    next(dist.glob("*.whl")).unlink()
    with pytest.raises(ValueError, match="exactly one"):
        release_mod.accepted_files(manifest, dist)


@pytest.mark.parametrize(
    "failure", ["tag-rejected", "dispatch-failed", "pypi-only", "partial-pypi"]
)
def test_recovery_plans_only_missing_work(release_mod, failure):
    manifest = release_manifest()
    manifest["files"] = {"package.whl": "1" * 64, "package.tar.gz": "2" * 64}
    published = {}
    if failure == "pypi-only":
        published = dict(manifest["files"])
    elif failure == "partial-pypi":
        published = {"package.whl": "1" * 64}
    observed = {
        "tag_commit": None if failure == "tag-rejected" else manifest["commit"],
        "pypi_files": published,
    }
    result = release_mod.recovery_plan(manifest, observed)
    assert result["create_tag"] == (failure == "tag-rejected")
    assert result["pypi_upload"] == sorted(manifest["files"].keys() - published.keys())
    assert result["commit"] == manifest["commit"]


@pytest.mark.parametrize(
    "observed",
    [
        {"tag_commit": "b" * 40, "pypi_files": {}},
        {"tag_commit": "a" * 40, "pypi_files": {"package.whl": "bad"}},
        {"tag_commit": "a" * 40, "pypi_files": {"unexpected.whl": None}},
    ],
)
def test_recovery_rejects_moved_tag_or_conflicting_file(release_mod, observed):
    manifest = release_manifest()
    manifest["files"] = {"package.whl": "1" * 64}
    with pytest.raises(ValueError):
        release_mod.recovery_plan(manifest, observed)


@pytest.mark.parametrize("field, value", [("tag", "v2.0.0"), ("commit", "invalid")])
def test_recovery_rejects_inconsistent_identity(release_mod, field, value):
    manifest = release_manifest()
    manifest[field] = value
    with pytest.raises(ValueError, match="identity"):
        release_mod.recovery_plan(manifest, {"tag_commit": None, "pypi_files": {}})


def test_version_proposal_rejects_unexpected_edits(
    repository, release_mod, monkeypatch
):
    root, _, _ = repository
    spec = importlib.util.spec_from_file_location(
        "check_version_patch", SCRIPTS / "check_version_patch.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.setattr(module, "ROOT", root)
    for path in (root / "pyproject.toml", root / "src/sample_package/__init__.py"):
        path.write_text(path.read_text().replace("1.2.3", "1.2.4"))
    assert module.check_version_patch("patch")["version"] == "1.2.4"
    (root / "pyproject.toml").write_text(
        (root / "pyproject.toml").read_text() + "# unexpected\n"
    )
    with pytest.raises(ValueError, match="Unexpected version edits"):
        module.check_version_patch("patch")


def test_version_proposal_has_no_repository_write_credentials():
    workflow = (SCRIPTS.parent / ".github/workflows/bump-version.yml").read_text()
    assert "contents: read" in workflow
    assert "persist-credentials: false" in workflow
    assert "bump-my-version==0.29.0" in workflow
    for forbidden in (
        "contents: write",
        "git push",
        "git commit",
        "git tag",
        "secrets.",
    ):
        assert forbidden not in workflow


def test_distribution_filename_mismatch_is_rejected(tmp_path, release_mod):
    dist = make_distributions(tmp_path)
    wheel = next(dist.glob("*.whl"))
    wheel.rename(dist / wheel.name.replace("1.2.3", "1.2.4"))
    with pytest.raises(ValueError, match="filename differs"):
        release_mod.check_distributions(dist, release_manifest())


@pytest.mark.parametrize("package", ["sample-package", "uictlapi"])
def test_installation_checks_use_separate_environments(
    tmp_path, release_mod, monkeypatch, package
):
    files = [tmp_path / "sample.whl", tmp_path / "sample.tar.gz"]
    calls = []
    monkeypatch.setenv("PYTHONPATH", "/untrusted/source")
    monkeypatch.setenv("PYTHONHOME", "/untrusted/python")

    def run(command, **kwargs):
        calls.append((command, kwargs))

    monkeypatch.setattr(release_mod.subprocess, "run", run)
    manifest = release_manifest() | {"package": package}
    release_mod.check_installations(files, manifest)
    width = 5 if package == "uictlapi" else 4
    assert len(calls) == width * 2
    assert calls[0][1]["cwd"] != calls[width][1]["cwd"]
    for index, artifact in enumerate(files):
        group = calls[index * width : (index + 1) * width]
        assert group[0][0][1:4] == ["-I", "-m", "venv"]
        assert group[1][0][-2:] == ["install", str(artifact.resolve())]
        assert group[2][0][-3:] == ["-m", "pip", "check"]
        assert group[3][0][-2:] == [package, manifest["version"]]
        if package == "uictlapi":
            assert Path(group[4][0][0]).name == "uictlapi"
            assert group[4][0][-1] == "--help"
        for _, kwargs in group:
            assert kwargs["check"] is True
            assert "PYTHONPATH" not in kwargs["env"]
            assert "PYTHONHOME" not in kwargs["env"]


@pytest.mark.parametrize("failed_step", [1, 2, 3, 4])
def test_failed_installation_probe_blocks_release(
    tmp_path, release_mod, monkeypatch, failed_step
):
    calls = []

    def run(command, **kwargs):
        calls.append(command)
        if len(calls) == failed_step + 1:
            raise subprocess.CalledProcessError(1, command)

    monkeypatch.setattr(release_mod.subprocess, "run", run)
    manifest = release_manifest() | {"package": "uictlapi"}
    with pytest.raises(subprocess.CalledProcessError):
        release_mod.check_installations([tmp_path / "sample.whl"], manifest)
    assert len(calls) == failed_step + 1


def test_release_workflow_checks_installations_before_publication():
    workflow = (SCRIPTS.parent / ".github/workflows/publish.yml").read_text()
    assert "python scripts/release_check.py verify --install" in workflow
    assert "needs: release-check" in workflow
