"""Load live e2e settings from a dotenv file and/or environment variables."""

from __future__ import annotations

import os
import re
import warnings
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Mapping, Optional, Union
from urllib.parse import urlsplit


_TRUE = {"1", "true", "yes", "on"}
_FALSE = {"0", "false", "no", "off"}
_CREDENTIAL_KEYS = ("UNIFI_E2E_HOST", "UNIFI_E2E_USERNAME", "UNIFI_E2E_PASSWORD")


@dataclass(frozen=True)
class E2ESettings:
    host: str
    username: str
    # Password is intentionally omitted from repr to keep failure output safe.
    verify_ssl: Union[bool, str] = True
    enable_write: bool = False
    config_path: Optional[Path] = None

    @property
    def skip_write(self) -> bool:
        """Compatibility alias; writes are disabled unless explicitly enabled."""
        return not self.enable_write

    def __repr__(self) -> str:
        return (
            f"E2ESettings(credentials=redacted, password=***, verify_ssl={bool(self.verify_ssl)}, "
            f"enable_write={self.enable_write})"
        )


def profile_path(env: Mapping[str, str]) -> Path:
    """Select the same profile for the setup script and the live tests."""
    if "UNIFI_E2E_CONFIG" in env:
        raw = env["UNIFI_E2E_CONFIG"]
    else:
        root = Path(env.get("XDG_CONFIG_HOME") or Path.home() / ".config")
        raw = str(root / "requests-unifi-auth" / "e2e.env")
    if not raw.strip() or any(ord(char) < 32 for char in raw):
        raise ValueError("Invalid e2e profile path")
    try:
        return Path(raw).expanduser()
    except RuntimeError:
        raise ValueError("Invalid e2e profile path") from None


def parse_dotenv(text: str) -> Dict[str, str]:
    values: Dict[str, str] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export ") :].strip()
        if "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip()
        if value.startswith("'") and value.endswith("'") and len(value) >= 2:
            value = value[1:-1].replace("'\\''", "'")
        elif value.startswith('"') and value.endswith('"') and len(value) >= 2:
            value = value[1:-1]
            decoded = []
            escaped = False
            for char in value:
                if escaped:
                    decoded.append({"n": "\n", "r": "\r", "t": "\t"}.get(char, char))
                    escaped = False
                elif char == "\\":
                    escaped = True
                else:
                    decoded.append(char)
            value = "".join(decoded) + ("\\" if escaped else "")
        values[key] = value
    return values


def load_dotenv_file(path: Path) -> Dict[str, str]:
    try:
        mode = path.stat().st_mode & 0o777
    except OSError:
        mode = 0
    if mode & 0o077:
        warnings.warn(
            f"e2e config is readable by group/other (mode {mode:o}); prefer chmod 600",
            UserWarning,
            stacklevel=2,
        )
    return parse_dotenv(path.read_text(encoding="utf-8"))


def _flag(raw: Optional[str], default: bool = False) -> bool:
    if raw is None:
        return default
    normalized = raw.strip().lower()
    if normalized in _TRUE:
        return True
    if normalized in _FALSE:
        return False
    raise ValueError("Invalid e2e boolean setting")


def _validate_host(host: str) -> str:
    try:
        parsed = urlsplit(host if "://" in host else f"https://{host}")
        if (
            parsed.scheme != "https"
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.path not in ("", "/")
            or parsed.query
            or parsed.fragment
            or re.search(r"[\s\\\x00-\x1f\x7f]", host)
            or parsed.port == 0
        ):
            raise ValueError
        parsed.hostname.encode("idna")
    except (ValueError, UnicodeError):
        raise ValueError("Invalid e2e HTTPS controller address") from None
    return f"https://{parsed.netloc}"


def load_e2e_settings(
    env: Optional[Mapping[str, str]] = None,
    *,
    config_path: Optional[Path] = None,
) -> Optional[tuple[E2ESettings, str]]:
    """Load credentials as one profile or one complete environment set.

    An explicit profile must exist. Partial environment credentials are rejected.
    Environment flags can override the selected source, except that either
    source can forbid writes. A complete environment set never inherits flags
    from a profile. Passwords remain separate from fixture representations.
    """
    env_map: Mapping[str, str] = os.environ if env is None else env
    explicit = config_path is not None or "UNIFI_E2E_CONFIG" in env_map
    path = (
        config_path.expanduser() if config_path is not None else profile_path(env_map)
    )
    if explicit and (not path.is_file() or path.is_symlink()):
        raise ValueError("The explicit e2e profile is unavailable or unsafe")

    supplied = [key in env_map for key in _CREDENTIAL_KEYS]
    if any(supplied) and not all(supplied):
        raise ValueError("Provide all e2e environment credentials together")
    if all(supplied):
        source = dict(env_map)
        selected_path = None
    elif path.is_file():
        if path.is_symlink():
            raise ValueError("The e2e profile must not be a symbolic link")
        try:
            source = load_dotenv_file(path)
        except (OSError, UnicodeError):
            raise ValueError("The e2e profile cannot be read") from None
        selected_path = path
    else:
        return None

    host = source.get("UNIFI_E2E_HOST", "")
    username = source.get("UNIFI_E2E_USERNAME", "").strip()
    password = source.get("UNIFI_E2E_PASSWORD", "")
    if not host or not username or not password:
        raise ValueError("The selected e2e credential set is incomplete")
    flags = ("UNIFI_E2E_VERIFY_SSL", "UNIFI_E2E_ENABLE_WRITE", "UNIFI_E2E_SKIP_WRITE")
    # Validate both sources, including flags hidden by an environment override.
    for mapping in (source, env_map):
        for key in flags:
            if key in mapping:
                _flag(mapping[key])
    verify = _flag(
        env_map.get("UNIFI_E2E_VERIFY_SSL", source.get("UNIFI_E2E_VERIFY_SSL")), True
    )
    enable = _flag(
        env_map.get("UNIFI_E2E_ENABLE_WRITE", source.get("UNIFI_E2E_ENABLE_WRITE"))
    )
    skip = _flag(source.get("UNIFI_E2E_SKIP_WRITE")) or _flag(
        env_map.get("UNIFI_E2E_SKIP_WRITE")
    )
    ca_bundle = env_map.get("UNIFI_E2E_CA_BUNDLE", source.get("UNIFI_E2E_CA_BUNDLE"))
    tls: Union[bool, str] = verify
    if ca_bundle:
        if not verify:
            raise ValueError("An e2e CA bundle requires TLS verification")
        ca_path = Path(ca_bundle).expanduser()
        if not ca_path.is_file():
            raise ValueError("The e2e CA bundle is unavailable")
        tls = str(ca_path)
    if not verify:
        warnings.warn(
            "E2E TLS certificate verification is disabled", UserWarning, stacklevel=2
        )
    settings = E2ESettings(
        host=_validate_host(host),
        username=username,
        verify_ssl=tls,
        enable_write=enable and not skip,
        config_path=selected_path,
    )
    return settings, password


def missing_config_message() -> str:
    return (
        "Live e2e credentials not found. Run ./scripts/init_e2e_config.sh "
        "or set UNIFI_E2E_HOST/USERNAME/PASSWORD together"
    )
