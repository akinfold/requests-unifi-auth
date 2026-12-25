"""Tests for compatibility matrix and UniFi Network badge updates."""

from __future__ import annotations

import json
import sys

import pytest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from update_compatibility import (  # noqa: E402
    latest_network_version,
    update_compatibility_file,
    write_unifi_network_badge,
)


def test_latest_network_version_picks_semver_max():
    assert (
        latest_network_version(["9.0.0", "10.5.67", "10.4.100", "unknown"]) == "10.5.67"
    )


def test_update_compatibility_writes_badge(tmp_path: Path):
    matrix = tmp_path / "COMPATIBILITY.md"
    badge = tmp_path / "badges" / "unifi-network.json"
    update_compatibility_file(
        package_version="0.1.4",
        network_version="10.5.67",
        os_version="unknown",
        path=matrix,
        badge_path=badge,
        date="2026-08-23",
    )
    update_compatibility_file(
        package_version="0.1.4",
        network_version="10.4.1",
        path=matrix,
        badge_path=badge,
        date="2026-08-20",
    )
    payload = json.loads(badge.read_text(encoding="utf-8"))
    assert payload["schemaVersion"] == 1
    assert payload["label"] == "UniFi Network"
    assert payload["message"] == "10.5.67"
    assert "10.5.67" in matrix.read_text(encoding="utf-8")


def test_write_unifi_network_badge_roundtrip(tmp_path: Path):
    path = write_unifi_network_badge("10.5.67", path=tmp_path / "unifi-network.json")
    assert json.loads(path.read_text(encoding="utf-8"))["message"] == "10.5.67"


@pytest.mark.parametrize("order", [("read-only", "full"), ("full", "read-only")])
def test_modes_retain_separate_dates_in_either_order(tmp_path: Path, order):
    matrix = tmp_path / "COMPATIBILITY.md"
    badge = tmp_path / "badge.json"
    for index, mode in enumerate(order, start=1):
        update_compatibility_file(
            package_version="0.3.0",
            network_version="11.0.104",
            os_version="6.0.19.36569",
            mode=mode,
            path=matrix,
            badge_path=badge,
            date=f"2026-12-0{index}",
        )
    text = matrix.read_text(encoding="utf-8")
    assert f"| 2026-12-01 | pass | {order[0]} |" in text
    assert f"| 2026-12-02 | pass | {order[1]} |" in text
    assert json.loads(badge.read_text())["message"] == "11.0.104"
    update_compatibility_file(
        package_version="0.3.0",
        network_version="11.0.104",
        os_version="6.0.19.36569",
        mode=order[1],
        path=matrix,
        badge_path=badge,
        date="2026-12-03",
    )
    text = matrix.read_text()
    assert f"| 2026-12-01 | pass | {order[0]} |" in text
    assert f"| 2026-12-03 | pass | {order[1]} |" in text


def test_new_modes_preserve_legacy_evidence(tmp_path: Path):
    matrix = tmp_path / "matrix.md"
    badge = tmp_path / "badge.json"
    legacy = "| 0.3.0 | 11.0.104 | 6.0.19.36569 | 2026-12-01 | pass | e2e |"
    matrix.write_text(
        "| Package | UniFi Network | UniFi OS | Date (UTC) | Result | Notes |\n|---|---|---|---|---|---|\n"
        + legacy
        + "\n"
    )
    update_compatibility_file(
        package_version="0.3.0",
        network_version="11.0.104",
        os_version="6.0.19.36569",
        mode="read-only",
        path=matrix,
        badge_path=badge,
    )
    assert legacy in matrix.read_text()


def test_failed_result_does_not_change_success_or_badge(tmp_path: Path):
    matrix, badge = tmp_path / "matrix.md", tmp_path / "badge.json"
    update_compatibility_file(
        package_version="0.3.0",
        network_version="11.0.104",
        mode="read-only",
        path=matrix,
        badge_path=badge,
    )
    original = matrix.read_bytes(), badge.read_bytes()
    with pytest.raises(ValueError):
        update_compatibility_file(
            package_version="0.3.0",
            network_version="99.0.0",
            result="fail",
            path=matrix,
            badge_path=badge,
        )
    assert (matrix.read_bytes(), badge.read_bytes()) == original


@pytest.mark.parametrize(
    "value", ["11.0.104|canary-label", "11.0.104\ncanary-control", "9" * 1000]
)
def test_invalid_versions_are_unknown_in_matrix_and_badge(tmp_path: Path, value: str):
    matrix, badge = tmp_path / "matrix.md", tmp_path / "badge.json"
    update_compatibility_file(
        package_version="0.3.0", network_version="10.0.0", path=matrix, badge_path=badge
    )
    update_compatibility_file(
        package_version=value,
        network_version=value,
        os_version=value,
        mode="read-only",
        path=matrix,
        badge_path=badge,
    )
    assert value not in matrix.read_text()
    assert "canary" not in matrix.read_text()
    assert "| unknown | unknown | unknown |" in matrix.read_text()
    assert json.loads(badge.read_text())["message"] == "10.0.0"


@pytest.mark.parametrize(
    "kwargs",
    [
        {"mode": "canary-mode"},
        {"notes": "canary-note"},
        {"date": "2026-12-25\ncanary-date"},
    ],
)
def test_invalid_matrix_metadata_does_not_create_artifacts(tmp_path: Path, kwargs):
    matrix, badge = tmp_path / "matrix.md", tmp_path / "badge.json"
    with pytest.raises(ValueError):
        update_compatibility_file(
            package_version="0.3.0",
            network_version="11.0.104",
            path=matrix,
            badge_path=badge,
            **kwargs,
        )
    assert not matrix.exists()
    assert not badge.exists()
