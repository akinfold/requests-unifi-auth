"""Sanitize and persist live e2e diagnostics for bug reports."""

from __future__ import annotations

import os
import tempfile
import re
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import requests

from requests_unifi_auth import __version__ as PACKAGE_VERSION

REPO_ROOT = Path(__file__).resolve().parents[2]
DIAGNOSTICS_PATH = REPO_ROOT / "e2e-diagnostics.md"

_VERSION_RE = re.compile(r"[0-9]{1,8}(?:\.[0-9]{1,8}){1,3}\Z")
_ALLOWED_PATHS = {
    "/api/auth/login",
    "/api/system",
    "/proxy/network/api/s/default/self",
    "/proxy/network/api/s/default/stat/sysinfo",
    "/proxy/network/api/s/default/stat/device",
    "/proxy/network/api/s/default/rest/usergroup",
}
_ALLOWED_LABELS = {
    "probe sysinfo",
    "probe system",
    "probe gateway",
    "request",
    "response",
    "authenticated GET",
    "authenticated GET after possible 401 login",
    "first authenticated GET",
    "second authenticated GET",
    "GET with bad password",
    "GET before CSRF check",
    "disposable write preflight",
    "disposable write create",
    "disposable write create verification",
    "disposable write update",
    "disposable write update verification",
    "disposable write cleanup discovery",
    "disposable write cleanup delete",
    "disposable write cleanup verification",
}
_ALLOWED_NOTES = {
    "login-on-401 path produced an authenticated response",
    "second GET reused authentication without another login",
    "bad password left session unauthenticated",
    "controller returned x-updated-csrf-token on GET",
    "X-CSRF-Token attached to prepared POST",
    "no CSRF token after login/GET; POST correctly omits X-CSRF-Token",
    "disposable write cleanup could not be verified",
}
_ALLOWED_ERRORS = {
    "RuntimeError",
    "ValueError",
    "AssertionError",
    "OSError",
    "Timeout",
    "ConnectTimeout",
    "ReadTimeout",
    "ConnectionError",
    "SSLError",
    "HTTPError",
    "RequestException",
    "JSONDecodeError",
    "redacted diagnostic message",
}


def sanitize_version(value: Any) -> str:
    """Return a bounded numeric version or an explicit unavailable marker."""
    return (
        value if isinstance(value, str) and _VERSION_RE.fullmatch(value) else "unknown"
    )


def _safe_path(value: str) -> str:
    if value in _ALLOWED_PATHS:
        return value
    prefix = "/proxy/network/api/s/default/rest/usergroup/"
    if (
        value.startswith(prefix)
        and value[len(prefix) :]
        and "/" not in value[len(prefix) :]
    ):
        return prefix + "{object_id}"
    return "unknown route"


def _safe_label(value: str) -> str:
    return value if value in _ALLOWED_LABELS else "operation"


def _safe_method(value: str) -> str:
    return (
        value
        if value in {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"}
        else "unknown"
    )


@dataclass
class HttpStep:
    label: str
    method: str
    path: str
    status_code: Optional[int]
    request_header_flags: Dict[str, bool]
    response_header_flags: Dict[str, bool]
    body_length: int
    error: Optional[str] = None


@dataclass
class DiagnosticsCollector:
    steps: List[HttpStep] = field(default_factory=list)
    network_version: Optional[str] = None
    os_version: Optional[str] = None
    notes: List[str] = field(default_factory=list)
    controller_host: Optional[str] = None

    def record_response(
        self,
        label: str,
        response: requests.Response,
        *,
        error: Optional[str] = None,
    ) -> None:
        parsed = urlparse(response.url)
        self.steps.append(
            HttpStep(
                label=_safe_label(label),
                method=_safe_method(response.request.method or ""),
                path=_safe_path(parsed.path or "/"),
                status_code=response.status_code,
                request_header_flags=_header_presence(response.request.headers),
                response_header_flags=_header_presence(response.headers),
                body_length=len(response.content or b""),
                # Callers may pass an arbitrary server or exception message. Do
                # not attempt heuristic redaction of text that can contain secrets.
                error="redacted diagnostic message" if error else None,
            )
        )

    def record_error(
        self, label: str, method: str, url: str, exc: BaseException
    ) -> None:
        parsed = urlparse(url)
        self.steps.append(
            HttpStep(
                label=_safe_label(label),
                method=_safe_method(method),
                path=_safe_path(parsed.path or "/"),
                status_code=None,
                request_header_flags={},
                response_header_flags={},
                body_length=0,
                # Exception messages are arbitrary third-party text and may embed
                # credentials, headers, or response bodies. The exception class is
                # sufficient for a public diagnostic artifact.
                error=type(exc).__name__
                if type(exc).__name__ in _ALLOWED_ERRORS
                else "exception",
            )
        )

    def render_markdown(self) -> str:
        lines = [
            "# e2e diagnostics (redacted)",
            "",
            f"- Generated (UTC): {datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}",
            f"- Package: requests-unifi-auth {sanitize_version(PACKAGE_VERSION)}",
            f"- Python: {sanitize_version(sys.version.split()[0])}",
            f"- requests: {sanitize_version(requests.__version__)}",
            f"- Controller host: {_redact_host(self.controller_host)}",
            f"- UniFi Network (probed): {sanitize_version(self.network_version)}",
            f"- UniFi OS (probed): {sanitize_version(self.os_version)}",
            "",
            "## Notes",
            "",
        ]
        if self.notes:
            lines.extend(
                f"- {note if note in _ALLOWED_NOTES else 'redacted diagnostic note'}"
                for note in self.notes[:100]
            )
        else:
            lines.append("- (none)")
        if len(self.notes) > 100:
            lines.append("- Additional notes omitted (limit: 100).")
        lines.extend(["", "## HTTP steps", ""])
        if not self.steps:
            lines.append("(no steps recorded)")
        for index, step in enumerate(self.steps[:200], start=1):
            lines.append(f"### {index}. {_safe_label(step.label)}")
            lines.append("")
            lines.append(f"- {_safe_method(step.method)} `{_safe_path(step.path)}`")
            lines.append(
                f"- status: {step.status_code if isinstance(step.status_code, int) and 100 <= step.status_code <= 599 else 'n/a'}"
            )
            lines.append(
                f"- body_length: {step.body_length if isinstance(step.body_length, int) and step.body_length >= 0 else 0}"
            )
            lines.append(
                f"- request headers present: {_format_flags(step.request_header_flags)}"
            )
            lines.append(
                f"- response headers present: {_format_flags(step.response_header_flags)}"
            )
            if step.error:
                lines.append(
                    f"- error: `{step.error if step.error in _ALLOWED_ERRORS else 'exception'}`"
                )
            lines.append("")
        if len(self.steps) > 200:
            lines.extend(["Additional HTTP steps omitted (limit: 200).", ""])
        lines.extend(
            [
                "## How to report",
                "",
                "Open a GitHub issue with the **E2E failure** template and paste this file",
                "(or attach it). Do not include passwords, cookies, or raw CSRF tokens.",
                "",
            ]
        )
        return "\n".join(lines)

    def write(self, path: Path = DIAGNOSTICS_PATH) -> Path:
        content = self.render_markdown()
        descriptor, temporary = tempfile.mkstemp(
            prefix=".e2e-diagnostics-", dir=path.parent
        )
        try:
            with os.fdopen(descriptor, "w", encoding="utf-8") as target:
                target.write(content)
            os.replace(temporary, path)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)
        return path

    def issue_body(self) -> str:
        return (
            "## Environment\n\n"
            f"- requests-unifi-auth: `{sanitize_version(PACKAGE_VERSION)}`\n"
            f"- Python: `{sanitize_version(sys.version.split()[0])}`\n"
            f"- UniFi Network: `{sanitize_version(self.network_version)}`\n"
            f"- UniFi OS: `{sanitize_version(self.os_version)}`\n\n"
            "## Diagnostics\n\n"
            "```markdown\n"
            f"{self.render_markdown()}\n"
            "```\n"
        )


def _header_presence(headers: Any) -> Dict[str, bool]:
    lower = {str(key).lower(): True for key in headers.keys()}
    return {
        name: bool(lower.get(name))
        for name in sorted(
            {
                "cookie",
                "set-cookie",
                "x-csrf-token",
                "x-updated-csrf-token",
                "content-type",
            }
        )
    }


def _format_flags(flags: Dict[str, bool]) -> str:
    if not flags:
        return "(none)"
    return ", ".join(
        f"{name}={'yes' if present else 'no'}"
        for name, present in flags.items()
        if name
        in {
            "cookie",
            "set-cookie",
            "x-csrf-token",
            "x-updated-csrf-token",
            "content-type",
        }
    )


def _redact_host(host: Optional[str]) -> str:
    if not host:
        return "unknown"
    return "redacted"


_CREDENTIAL_URL_RE = re.compile(r"(?i)([a-z][a-z0-9+.-]*://)([^/?#]*@)")
_SECRET_PARAMETER_RE = re.compile(
    r"(?i)([?&](?:access[_-]?token|api[_-]?key|auth|authorization|cookie|"
    r"csrf(?:[_-]?token)?|pass(?:word|wd)?|token)=)[^&#]*"
)
_SECRET_HEADER_RE = re.compile(
    r"(?i)\b(authorization|proxy-authorization|cookie|set-cookie|"
    r"x-csrf-token|x-updated-csrf-token)\s*[:=]"
)


def _sanitize_error(value: str) -> str:
    """Remove common secret carriers, controls, and Markdown delimiters."""
    flattened = "".join(
        char if char.isprintable() and char not in "`<>|" else " "
        for char in str(value)
    )
    flattened = _CREDENTIAL_URL_RE.sub(r"\1 redacted @", flattened)
    flattened = _SECRET_PARAMETER_RE.sub(r"\1redacted", flattened)
    secret_header = _SECRET_HEADER_RE.search(flattened)
    if secret_header:
        flattened = (
            f"{flattened[: secret_header.start()]}{secret_header.group(1)}: redacted"
        )
    return " ".join(flattened.split())[:500]
