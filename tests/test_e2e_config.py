"""Unit tests for e2e config loading (no live controller)."""

from __future__ import annotations

import sys

import pytest
from pathlib import Path

from pathlib import Path as _Path

# Import the loader without pulling in live e2e fixtures.
sys.path.insert(0, str(_Path(__file__).resolve().parent / "e2e"))
from config import load_e2e_settings, parse_dotenv  # noqa: E402


def test_parse_dotenv_ignores_comments_and_exports():
    text = """
# comment
export UNIFI_E2E_HOST=192.168.1.1
UNIFI_E2E_USERNAME="e2e-user"
UNIFI_E2E_PASSWORD='s3cret'
UNIFI_E2E_VERIFY_SSL=true
"""
    values = parse_dotenv(text)
    assert values["UNIFI_E2E_HOST"] == "192.168.1.1"
    assert values["UNIFI_E2E_USERNAME"] == "e2e-user"
    assert values["UNIFI_E2E_PASSWORD"] == "s3cret"
    assert values["UNIFI_E2E_VERIFY_SSL"] == "true"


def test_load_e2e_settings_from_file(tmp_path: Path, monkeypatch):
    monkeypatch.delenv("UNIFI_E2E_HOST", raising=False)
    monkeypatch.delenv("UNIFI_E2E_USERNAME", raising=False)
    monkeypatch.delenv("UNIFI_E2E_PASSWORD", raising=False)
    monkeypatch.delenv("UNIFI_E2E_CONFIG", raising=False)

    config = tmp_path / "e2e.env"
    config.write_text(
        "UNIFI_E2E_HOST=ctrl.example\n"
        "UNIFI_E2E_USERNAME=user\n"
        "UNIFI_E2E_PASSWORD=pass\n"
        "UNIFI_E2E_SKIP_WRITE=true\n",
        encoding="utf-8",
    )
    config.chmod(0o600)

    loaded = load_e2e_settings(env={}, config_path=config)
    assert loaded is not None
    settings, password = loaded
    assert settings.host == "https://ctrl.example"
    assert settings.username == "user"
    assert password == "pass"
    assert settings.skip_write is True
    assert "password=***" in repr(settings)
    assert "password='pass'" not in repr(settings)
    assert 'password="pass"' not in repr(settings)


def test_env_overrides_file(tmp_path: Path):
    config = tmp_path / "e2e.env"
    config.write_text(
        "UNIFI_E2E_HOST=from-file\n"
        "UNIFI_E2E_USERNAME=file-user\n"
        "UNIFI_E2E_PASSWORD=file-pass\n",
        encoding="utf-8",
    )
    config.chmod(0o600)
    env = {
        "UNIFI_E2E_HOST": "from-env",
        "UNIFI_E2E_USERNAME": "file-user",
        "UNIFI_E2E_PASSWORD": "file-pass",
    }
    loaded = load_e2e_settings(env=env, config_path=config)
    assert loaded is not None
    settings, _password = loaded
    assert settings.host == "https://from-env"


def _profile(path: Path, *, host: str = "ctrl.example", extra: str = "") -> Path:
    path.write_text(
        f"UNIFI_E2E_HOST={host}\n"
        "UNIFI_E2E_USERNAME=synthetic-user\n"
        "UNIFI_E2E_PASSWORD=synthetic-password\n" + extra,
        encoding="utf-8",
    )
    path.chmod(0o600)
    return path


def test_missing_explicit_profile_does_not_fall_back(tmp_path: Path):
    fallback = tmp_path / "requests-unifi-auth" / "e2e.env"
    fallback.parent.mkdir()
    _profile(fallback, extra="UNIFI_E2E_ENABLE_WRITE=true\n")
    with pytest.raises(ValueError, match="explicit e2e profile"):
        load_e2e_settings(
            env={
                "XDG_CONFIG_HOME": str(tmp_path),
                "UNIFI_E2E_CONFIG": str(tmp_path / "absent.env"),
            }
        )


@pytest.mark.parametrize(
    "key", ["UNIFI_E2E_HOST", "UNIFI_E2E_USERNAME", "UNIFI_E2E_PASSWORD"]
)
def test_partial_environment_credentials_never_mix_with_profile(
    tmp_path: Path, key: str
):
    profile = _profile(tmp_path / "profile.env")
    with pytest.raises(ValueError, match="all e2e environment credentials"):
        load_e2e_settings(env={key: "synthetic-canary"}, config_path=profile)


def test_complete_environment_does_not_inherit_profile_write_permission(tmp_path: Path):
    profile = _profile(
        tmp_path / "write.env",
        extra="UNIFI_E2E_ENABLE_WRITE=true\nUNIFI_E2E_VERIFY_SSL=false\n",
    )
    loaded = load_e2e_settings(
        env={
            "UNIFI_E2E_HOST": "other.example",
            "UNIFI_E2E_USERNAME": "other-user",
            "UNIFI_E2E_PASSWORD": "other-password",
        },
        config_path=profile,
    )
    settings, _ = loaded
    assert settings.host == "https://other.example"
    assert settings.verify_ssl is True
    assert settings.enable_write is False
    assert settings.config_path is None


@pytest.mark.parametrize(
    "flag", ["UNIFI_E2E_ENABLE_WRITE", "UNIFI_E2E_VERIFY_SSL", "UNIFI_E2E_SKIP_WRITE"]
)
@pytest.mark.parametrize("value", ["", "tru", "synthetic-canary"])
def test_unknown_flags_fail_without_echoing_input(
    tmp_path: Path, flag: str, value: str
):
    with pytest.raises(ValueError) as caught:
        load_e2e_settings(
            env={flag: value}, config_path=_profile(tmp_path / "profile.env")
        )
    assert "synthetic-canary" not in str(caught.value)


def test_either_source_can_forbid_writes(tmp_path: Path):
    profile = _profile(
        tmp_path / "profile.env",
        extra="UNIFI_E2E_ENABLE_WRITE=true\nUNIFI_E2E_SKIP_WRITE=true\n",
    )
    settings, _ = load_e2e_settings(
        env={"UNIFI_E2E_SKIP_WRITE": "false"}, config_path=profile
    )
    assert settings.skip_write
    profile = _profile(profile, extra="UNIFI_E2E_ENABLE_WRITE=true\n")
    settings, _ = load_e2e_settings(
        env={"UNIFI_E2E_SKIP_WRITE": "true"}, config_path=profile
    )
    assert settings.skip_write


@pytest.mark.parametrize(
    "host",
    [
        "http://ctrl.example",
        "https://u:secret@ctrl.example",
        "ctrl.example/path",
        "ctrl.example?token=secret",
        "ctrl.example:0",
        "ctrl.example:65536",
        "ctrl.example\\suffix",
        "ctrl. example",
    ],
)
def test_invalid_target_is_rejected_before_credentials_are_used(
    tmp_path: Path, host: str
):
    # Use environment values so embedded newlines cannot become dotenv syntax.
    with pytest.raises(ValueError, match="HTTPS controller address"):
        load_e2e_settings(
            env={
                "UNIFI_E2E_HOST": host,
                "UNIFI_E2E_USERNAME": "user",
                "UNIFI_E2E_PASSWORD": "password",
            }
        )


def test_two_profiles_keep_tls_and_write_settings_separate(tmp_path: Path):
    ca = tmp_path / "synthetic-ca.pem"
    ca.write_text("synthetic CA placeholder", encoding="utf-8")
    first = _profile(
        tmp_path / "first.env",
        extra=f"UNIFI_E2E_CA_BUNDLE={ca}\nUNIFI_E2E_ENABLE_WRITE=true\n",
    )
    second = _profile(tmp_path / "second.env", host="other.example")
    first_settings, _ = load_e2e_settings(env={"UNIFI_E2E_CONFIG": str(first)})
    second_settings, _ = load_e2e_settings(env={"UNIFI_E2E_CONFIG": str(second)})
    assert first_settings.verify_ssl == str(ca)
    assert first_settings.enable_write
    assert second_settings.verify_ssl is True
    assert not second_settings.enable_write
    assert "ctrl.example" not in repr(first_settings)
    assert "synthetic-user" not in repr(first_settings)


def test_explicit_insecure_tls_warns_without_showing_target(tmp_path: Path):
    profile = _profile(tmp_path / "profile.env", extra="UNIFI_E2E_VERIFY_SSL=false\n")
    with pytest.warns(UserWarning, match="certificate verification is disabled"):
        settings, _ = load_e2e_settings(env={}, config_path=profile)
    assert settings.verify_ssl is False
