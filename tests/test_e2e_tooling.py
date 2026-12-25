"""Local regression tests for live e2e support helpers."""

from __future__ import annotations

import json
import os
import pty
import select
import stat
import subprocess
import sys
import termios
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Dict, Optional

import pytest
import requests

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "tests"))
sys.path.insert(0, str(REPO_ROOT / "scripts"))

from e2e.config import E2ESettings, load_e2e_settings, parse_dotenv  # noqa: E402
from e2e import conftest as e2e_conftest  # noqa: E402
from e2e.diagnostics import (  # noqa: E402
    DiagnosticsCollector,
    _sanitize_error,
)
from e2e.gating import (  # noqa: E402
    REQUIRED_E2E_TESTS,
    REQUIRED_READ_ONLY_E2E_TESTS,
    WRITE_E2E_TEST,
    e2e_run_is_complete,
)
from e2e.write_probe import run_disposable_write_round_trip  # noqa: E402


def _complete_gate_state() -> Dict[str, object]:
    phases = {"setup": "passed", "call": "passed", "teardown": "passed"}
    return {
        "failed": False,
        "write_enabled": True,
        "phase_outcomes": {name: dict(phases) for name in REQUIRED_E2E_TESTS},
    }


def test_dotenv_round_trips_special_values() -> None:
    values = {
        "UNIFI_E2E_USERNAME": "  user 'quoted'  ",
        "UNIFI_E2E_PASSWORD": r"  p# $ = \\ ' \"  ",
        "UNICODE": "Привет мир",
    }
    encoded = "\n".join(
        f"{key}='{value.replace(chr(39), chr(39) + chr(92) + chr(39) + chr(39))}'"
        for key, value in values.items()
    )
    assert parse_dotenv(encoded) == values


def test_dotenv_accepts_whitespace_around_assignment() -> None:
    assert parse_dotenv('UNIFI_E2E_PASSWORD = "synthetic-secret"') == {
        "UNIFI_E2E_PASSWORD": "synthetic-secret"
    }


def test_pytest_failure_output_does_not_show_assertion_secrets(
    tmp_path: Path,
) -> None:
    secrets = (
        "synthetic-cookie-secret-for-output-test",
        "synthetic-current-csrf-token-for-output-test",
        "synthetic-rotated-csrf-token-for-output-test",
    )
    test_file = tmp_path / "test_failure_output.py"
    test_file.write_text(
        "from e2e.safe_assertions import assert_secret_condition\n\n"
        "def test_cookie_failure():\n"
        f"    cookie_state = {secrets[0]!r}\n"
        "    assert_secret_condition(\n"
        "        cookie_state is None,\n"
        '        "bad password unexpectedly populated the cookie state",\n'
        "    )\n\n"
        "def test_csrf_failure():\n"
        f"    current_token = {secrets[1]!r}\n"
        f"    rotated_token = {secrets[2]!r}\n"
        "    assert_secret_condition(\n"
        "        current_token == rotated_token,\n"
        '        "authentication state did not retain the rotated CSRF token",\n'
        "    )\n",
        encoding="utf-8",
    )
    env = os.environ.copy()
    pythonpath = [str(REPO_ROOT / "tests")]
    if existing_pythonpath := env.get("PYTHONPATH"):
        pythonpath.append(existing_pythonpath)
    env["PYTHONPATH"] = os.pathsep.join(pythonpath)
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "-c",
            str(REPO_ROOT / "pyproject.toml"),
            "-q",
            str(test_file),
        ],
        cwd=REPO_ROOT,
        env=env,
        check=False,
        capture_output=True,
        text=True,
    )
    output = result.stdout + result.stderr
    assert result.returncode == 1
    for secret in secrets:
        assert secret not in output
    assert "bad password unexpectedly populated the cookie state" in output
    assert "authentication state did not retain the rotated CSRF token" in output


def _read_until(fd: int, expected: bytes, output: bytearray) -> None:
    deadline = time.monotonic() + 10
    while expected not in output:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError(f"helper did not print expected prompt: {expected!r}")
        ready, _, _ = select.select([fd], [], [], remaining)
        if ready:
            chunk = os.read(fd, 4096)
            if not chunk:
                raise EOFError(f"helper exited before prompt: {expected!r}")
            output.extend(chunk)


@pytest.mark.parametrize("value", ["", "  ", "name\n"])
def test_empty_or_invalid_profile_never_selects_the_default(tmp_path, value):
    env = {"UNIFI_E2E_CONFIG": value, "XDG_CONFIG_HOME": str(tmp_path)}
    with pytest.raises(ValueError, match="Invalid e2e profile path"):
        load_e2e_settings(env=env)
    result = subprocess.run(
        ["bash", str(REPO_ROOT / "scripts" / "init_e2e_config.sh")],
        env={**os.environ, **env},
        stdin=subprocess.DEVNULL,
        capture_output=True,
    )
    assert result.returncode != 0
    assert b"Invalid e2e profile path" in result.stderr
    assert not list(tmp_path.iterdir())


def test_setup_and_loader_expand_the_same_profile(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    path = "~/private profile/test.env"
    _run_config_helper(Path(path), "synthetic-password")
    settings, _ = load_e2e_settings(env={"UNIFI_E2E_CONFIG": path})
    assert settings.config_path == tmp_path / "private profile" / "test.env"
    assert settings.skip_write


def _run_config_helper(config_path: Path, password: str) -> bytes:
    master_fd, slave_fd = pty.openpty()
    env = os.environ.copy()
    env["UNIFI_E2E_CONFIG"] = str(config_path)
    process = subprocess.Popen(
        ["bash", str(REPO_ROOT / "scripts" / "init_e2e_config.sh")],
        stdin=slave_fd,
        stdout=slave_fd,
        stderr=slave_fd,
        env=env,
        close_fds=True,
    )
    os.close(slave_fd)
    output = bytearray()
    conversations = [
        (b"Controller host", b"ctrl.example\n", False),
        (b"Username", b"synthetic-user\n", False),
        (b"Password (", password.encode() + b"\n", True),
        (b"Confirm password", password.encode() + b"\n", True),
        (b"Verify TLS", b"true\n", False),
        (b"Enable disposable write", b"false\n", False),
        (b"CA bundle PEM path", b"\n", False),
    ]
    try:
        for prompt, answer, hidden in conversations:
            _read_until(master_fd, prompt, output)
            if hidden:
                deadline = time.monotonic() + 2
                while termios.tcgetattr(master_fd)[3] & termios.ECHO:
                    if time.monotonic() >= deadline:
                        raise TimeoutError(
                            "password prompt did not disable terminal echo"
                        )
                    time.sleep(0.01)
            os.write(master_fd, answer)
        _read_until(master_fd, b"Wrote ", output)
        return_code = process.wait(timeout=10)
        while True:
            ready, _, _ = select.select([master_fd], [], [], 0)
            if not ready:
                break
            try:
                chunk = os.read(master_fd, 4096)
                if not chunk:
                    break
                output.extend(chunk)
            except OSError:
                break
    finally:
        os.close(master_fd)
        if process.poll() is None:
            process.kill()
            process.wait()
    assert return_code == 0, output.decode(errors="replace")
    return bytes(output)


def test_config_helper_preserves_password_spaces_and_parent_mode(
    tmp_path: Path,
) -> None:
    parent = tmp_path / "shared-config"
    parent.mkdir(mode=0o750)
    parent.chmod(0o750)
    config_path = parent / "e2e.env"
    password = "  p# $ = \\ ' synthetic  "

    output = _run_config_helper(config_path, password)

    assert stat.S_IMODE(parent.stat().st_mode) == 0o750
    assert stat.S_IMODE(config_path.stat().st_mode) == 0o600
    assert (
        parse_dotenv(config_path.read_text(encoding="utf-8"))["UNIFI_E2E_PASSWORD"]
        == password
    )
    assert password.encode() not in output


@pytest.mark.parametrize(
    "secret_text",
    [
        "https://alice:two words@example.test/x",
        "https://alice:pa@ss@example.test/x",
        "https://alice:line\nbreak@example.test/x",
        "https://example.test/x?token=token-secret&safe=yes",
        "Authorization: bearer-secret",
        "Authorization: Bearer bearer-secret",
        "Cookie=session-secret",
    ],
)
def test_diagnostic_text_redacts_secret_carriers(secret_text: str) -> None:
    sanitized = _sanitize_error(secret_text)
    assert "alice" not in sanitized
    assert "two words" not in sanitized
    assert "pa@ss" not in sanitized
    assert "line break" not in sanitized
    assert "token-secret" not in sanitized
    assert "bearer-secret" not in sanitized
    assert "session-secret" not in sanitized


def test_diagnostics_never_persists_exception_or_response_error_text() -> None:
    collector = DiagnosticsCollector(
        controller_host="https://user:host-secret@example.test"
    )
    collector.record_error(
        "request",
        "GET",
        "https://example.test/api",
        RuntimeError("failed https://alice:error-secret@example.test/x"),
    )
    response = _response(
        "GET", "https://example.test/api", 500, {"meta": {"rc": "error"}}
    )
    collector.record_response(
        "response",
        response,
        error="Authorization: response-secret",
    )

    rendered = collector.render_markdown()

    for secret in ("host-secret", "alice", "error-secret", "response-secret"):
        assert secret not in rendered
    assert "RuntimeError" in rendered
    assert "Controller host: redacted" in rendered


def test_compatibility_gate_requires_every_successful_phase() -> None:
    state = _complete_gate_state()
    collected = set(REQUIRED_E2E_TESTS) | {"test_optional_probe"}
    assert e2e_run_is_complete(state, collected, 0)

    for phase in ("setup", "call", "teardown"):
        broken = _complete_gate_state()
        test_name = next(iter(REQUIRED_E2E_TESTS))
        broken["phase_outcomes"][test_name].pop(phase)  # type: ignore[index,union-attr]
        assert not e2e_run_is_complete(broken, collected, 0)


def test_compatibility_gate_rejects_missing_skip_and_failure() -> None:
    state = _complete_gate_state()
    collected = set(REQUIRED_E2E_TESTS)
    assert not e2e_run_is_complete(state, {next(iter(collected))}, 0)

    test_name = next(iter(REQUIRED_E2E_TESTS))
    state["phase_outcomes"][test_name]["call"] = "skipped"  # type: ignore[index]
    assert not e2e_run_is_complete(state, collected, 0)

    state = _complete_gate_state()
    state["failed"] = True
    assert not e2e_run_is_complete(state, collected, 0)

    assert not e2e_run_is_complete(_complete_gate_state(), collected, 1)
    assert not e2e_run_is_complete({}, collected, 0)


def test_compatibility_gate_accepts_read_only_run() -> None:
    state = _complete_gate_state()
    state["write_enabled"] = False
    state["phase_outcomes"][WRITE_E2E_TEST]["call"] = "skipped"  # type: ignore[index]

    assert e2e_run_is_complete(state, set(REQUIRED_E2E_TESTS), 0)

    test_name = next(iter(REQUIRED_READ_ONLY_E2E_TESTS))
    state["phase_outcomes"][test_name]["call"] = "skipped"  # type: ignore[index]
    assert not e2e_run_is_complete(state, set(REQUIRED_E2E_TESTS), 0)


def test_diagnostics_fixture_publishes_write_flag_and_versions() -> None:
    state = _complete_gate_state()
    state.update({"versions": {}, "ran": False})
    request = SimpleNamespace(config=SimpleNamespace(_e2e_session_state=state))
    collector = DiagnosticsCollector()
    collector.network_version = "10.0"
    collector.os_version = "5.0"
    settings = E2ESettings("ctrl.example", "synthetic-user", enable_write=True)

    fixture = e2e_conftest._publish_diagnostics.__wrapped__(
        request, collector, settings
    )
    next(fixture)
    assert state["write_enabled"] is True
    with pytest.raises(StopIteration):
        next(fixture)
    assert state["versions"] == {"network_version": "10.0", "os_version": "5.0"}


def _response(
    method: str,
    url: str,
    status: int,
    payload: Optional[Dict[str, object]] = None,
) -> requests.Response:
    response = requests.Response()
    response.status_code = status
    response.url = url
    response.request = requests.Request(method, url).prepare()
    response.headers["Content-Type"] = "application/json"
    response._content = b"" if payload is None else json.dumps(payload).encode()
    return response


class FakeWriteSession:
    def __init__(
        self,
        *,
        create_status: int = 200,
        raise_after_create: bool = False,
        reject_delete: bool = False,
        invalid_cleanup_inventory: bool = False,
        idless_cleanup_inventory: bool = False,
        unrelated_create_response: bool = False,
        unrelated_update_response: bool = False,
    ) -> None:
        self.create_status = create_status
        self.raise_after_create = raise_after_create
        self.reject_delete = reject_delete
        self.invalid_cleanup_inventory = invalid_cleanup_inventory
        self.idless_cleanup_inventory = idless_cleanup_inventory
        self.unrelated_create_response = unrelated_create_response
        self.unrelated_update_response = unrelated_update_response
        self.delete_attempted = False
        self.objects: Dict[str, Dict[str, object]] = (
            {"preexisting-id": {"_id": "preexisting-id", "name": "unrelated-group"}}
            if unrelated_create_response or unrelated_update_response
            else {}
        )
        self.methods = []

    def request(self, method: str, url: str, **kwargs) -> requests.Response:
        self.methods.append(method)
        payload = kwargs.get("json") or {}
        if method == "POST":
            object_id = "synthetic-id"
            self.objects[object_id] = dict(payload, _id=object_id)
            if self.raise_after_create:
                raise requests.Timeout("synthetic uncertain create")
            response_data = [self.objects[object_id]]
            if self.unrelated_create_response:
                response_data.insert(0, self.objects["preexisting-id"])
            return _response(
                method,
                url,
                self.create_status,
                {"meta": {"rc": "ok"}, "data": response_data},
            )
        if method == "PUT":
            object_id = url.rsplit("/", 1)[-1]
            self.objects[object_id] = dict(payload, _id=object_id)
            response_data = [self.objects[object_id]]
            if self.unrelated_update_response:
                response_data.insert(0, self.objects["preexisting-id"])
            return _response(
                method,
                url,
                200,
                {"meta": {"rc": "ok"}, "data": response_data},
            )
        if method == "DELETE":
            self.delete_attempted = True
            object_id = url.rsplit("/", 1)[-1]
            if self.invalid_cleanup_inventory or self.idless_cleanup_inventory:
                return _response(method, url, 200, {"meta": {"rc": "ok"}, "data": []})
            if self.reject_delete:
                return _response(
                    method,
                    url,
                    200,
                    {"meta": {"rc": "error"}, "data": []},
                )
            self.objects.pop(object_id, None)
            return _response(method, url, 200, {"meta": {"rc": "ok"}, "data": []})
        if method == "GET":
            if self.invalid_cleanup_inventory and self.delete_attempted:
                return _response(method, url, 200, {"meta": {"rc": "ok"}})
            if self.idless_cleanup_inventory and self.delete_attempted:
                items = []
                for item in self.objects.values():
                    items.append(
                        {key: value for key, value in item.items() if key != "_id"}
                    )
                return _response(
                    method,
                    url,
                    200,
                    {"meta": {"rc": "ok"}, "data": items},
                )
            return _response(
                method,
                url,
                200,
                {"meta": {"rc": "ok"}, "data": list(self.objects.values())},
            )
        raise AssertionError(f"unexpected method {method}")


def _run_write_probe(session: FakeWriteSession) -> None:
    run_disposable_write_round_trip(
        session,  # type: ignore[arg-type]
        DiagnosticsCollector(),
        "https://ctrl.example",
        True,
        "requests-unifi-auth-e2e-synthetic",
    )


def test_disposable_write_probe_updates_and_verifies_cleanup() -> None:
    session = FakeWriteSession()
    _run_write_probe(session)
    assert session.objects == {}
    assert {"POST", "PUT", "GET", "DELETE"}.issubset(session.methods)


def test_disposable_write_probe_cleans_up_after_http_error() -> None:
    session = FakeWriteSession(create_status=500)
    with pytest.raises(AssertionError, match="unexpected HTTP status"):
        _run_write_probe(session)
    assert session.objects == {}
    assert "DELETE" in session.methods


def test_disposable_write_probe_does_not_delete_unrelated_create_response_object():
    session = FakeWriteSession(
        create_status=500,
        unrelated_create_response=True,
    )
    with pytest.raises(AssertionError, match="unexpected HTTP status"):
        _run_write_probe(session)
    assert set(session.objects) == {"preexisting-id"}


def test_disposable_write_probe_does_not_delete_unrelated_update_response_object():
    session = FakeWriteSession(unrelated_update_response=True)
    _run_write_probe(session)
    assert set(session.objects) == {"preexisting-id"}


def test_disposable_write_probe_recovers_uncertain_creation() -> None:
    session = FakeWriteSession(raise_after_create=True)
    with pytest.raises(requests.Timeout):
        _run_write_probe(session)
    assert session.objects == {}
    assert "DELETE" in session.methods


def test_disposable_write_probe_rejects_unverified_cleanup() -> None:
    session = FakeWriteSession(reject_delete=True)
    with pytest.raises(AssertionError, match="cleanup"):
        _run_write_probe(session)
    assert session.objects


def test_disposable_write_probe_rejects_invalid_cleanup_inventory() -> None:
    session = FakeWriteSession(invalid_cleanup_inventory=True)
    with pytest.raises(AssertionError, match="cleanup"):
        _run_write_probe(session)
    assert session.objects


def test_disposable_write_probe_rejects_idless_matching_object() -> None:
    session = FakeWriteSession(idless_cleanup_inventory=True)
    with pytest.raises(AssertionError, match="cleanup"):
        _run_write_probe(session)
    assert session.objects


@pytest.mark.parametrize(
    "network",
    [
        "11.0.104\ncanary-version",
        "11.0.104|canary-version",
        "9" * 1000,
        "canary-version",
    ],
)
def test_diagnostic_outputs_reject_untrusted_metadata(
    tmp_path: Path, network: str, capsys, monkeypatch
):
    collector = DiagnosticsCollector(network_version=network, os_version="5.1.34.34103")
    collector.notes.append("canary-note")
    collector.record_error(
        "canary-label",
        "canary-method",
        "https://ctrl.example/private/canary-id?token=canary-query",
        RuntimeError("canary-exception"),
    )
    collector.record_response(
        "disposable write cleanup delete",
        _response(
            "DELETE",
            "https://ctrl.example/proxy/network/api/s/default/rest/usergroup/canary-object-id",
            500,
        ),
    )
    path = tmp_path / "diagnostics.md"
    path.write_text("old content", encoding="utf-8")
    path.chmod(0o644)
    write = collector.write
    monkeypatch.setattr(collector, "write", lambda: write(path))
    config = SimpleNamespace(
        _e2e_session_state={"ran": True, "failed": True}, _e2e_diagnostics=collector
    )
    session = SimpleNamespace(config=config, items=[])
    e2e_conftest.pytest_sessionfinish(session, 1)
    terminal = capsys.readouterr().out
    for output in (terminal, path.read_text(encoding="utf-8"), collector.issue_body()):
        assert "canary-" not in output
        assert "unknown route" in output
        assert "/usergroup/{object_id}" in output
        assert "unknown" in output
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


class AdversarialWriteSession(FakeWriteSession):
    def __init__(self, scenario: str):
        super().__init__()
        self.scenario = scenario
        if scenario in {"foreign-id", "renamed-baseline-id"}:
            self.objects["foreign-id"] = {"_id": "foreign-id", "name": "existing-group"}

    def request(self, method: str, url: str, **kwargs) -> requests.Response:
        if method == "POST" and self.scenario == "renamed-baseline-id":
            self.methods.append(method)
            self.objects["foreign-id"]["name"] = kwargs["json"]["name"]
            return _response(method, url, 200, {"meta": {"rc": "ok"}, "data": []})
        if method == "DELETE" and self.scenario == "renamed-survivor":
            self.methods.append(method)
            self.delete_attempted = True
            self.objects["synthetic-id"]["name"] = "renamed-outside-probe"
            return _response(method, url, 200, {"meta": {"rc": "ok"}, "data": []})
        response = super().request(method, url, **kwargs)
        if method == "POST":
            if self.scenario == "two-matches":
                self.objects["second-id"] = dict(
                    self.objects["synthetic-id"], _id="second-id"
                )
            elif self.scenario == "foreign-id":
                response = _response(
                    method,
                    url,
                    200,
                    {
                        "meta": {"rc": "ok"},
                        "data": [dict(kwargs["json"], _id="foreign-id")],
                    },
                )
        if method == "GET" and (
            self.scenario == "partial-preflight"
            or self.scenario == "partial-verification"
            and self.delete_attempted
        ):
            return _response(
                method,
                url,
                200,
                {
                    "meta": {"rc": "ok", "total": len(self.objects) + 1},
                    "data": list(self.objects.values()),
                },
            )
        return response


@pytest.mark.parametrize(
    "scenario",
    [
        "renamed-survivor",
        "two-matches",
        "foreign-id",
        "partial-preflight",
        "partial-verification",
    ],
)
def test_write_probe_rejects_ambiguous_or_incomplete_cleanup(scenario: str):
    session = AdversarialWriteSession(scenario)
    with pytest.raises(AssertionError):
        _run_write_probe(session)
    if scenario in {"two-matches", "foreign-id", "partial-preflight"}:
        assert "DELETE" not in session.methods
    if scenario == "partial-preflight":
        assert "POST" not in session.methods
    if scenario == "renamed-survivor":
        assert session.objects["synthetic-id"]["name"] == "renamed-outside-probe"
    if scenario == "foreign-id":
        assert session.objects["foreign-id"]["name"] == "existing-group"


def test_write_probe_cannot_update_a_baseline_id_discovered_after_creation():
    session = AdversarialWriteSession("renamed-baseline-id")
    with pytest.raises(AssertionError):
        _run_write_probe(session)
    assert session.methods[:3] == ["GET", "POST", "GET"]
    assert "PUT" not in session.methods
    assert "DELETE" not in session.methods
    assert session.objects == {
        "foreign-id": {
            "_id": "foreign-id",
            "name": "requests-unifi-auth-e2e-synthetic",
        }
    }


def test_two_tls_profiles_use_selected_ca_in_an_adapter_model(tmp_path: Path):
    from e2e.config import load_e2e_settings

    class TrustModelAdapter(requests.adapters.BaseAdapter):
        def send(self, request, **kwargs):
            expected = str(tmp_path / "trusted.pem")
            if kwargs["verify"] != expected:
                raise requests.exceptions.SSLError("synthetic untrusted certificate")
            return _response(request.method, request.url, 200)

        def close(self):
            pass

    for name in ("trusted", "untrusted"):
        ca = tmp_path / f"{name}.pem"
        ca.write_text("synthetic certificate placeholder", encoding="utf-8")
        profile = tmp_path / f"{name}.env"
        profile.write_text(
            f"UNIFI_E2E_HOST={name}.example\nUNIFI_E2E_USERNAME=user\nUNIFI_E2E_PASSWORD=password\nUNIFI_E2E_CA_BUNDLE={ca}\n",
            encoding="utf-8",
        )
        profile.chmod(0o600)
        settings, _ = load_e2e_settings(env={}, config_path=profile)
        with requests.Session() as session:
            session.mount("https://", TrustModelAdapter())
            if name == "trusted":
                assert (
                    session.get(settings.host, verify=settings.verify_ssl).status_code
                    == 200
                )
            else:
                with pytest.raises(requests.exceptions.SSLError):
                    session.get(settings.host, verify=settings.verify_ssl)


def test_failed_live_report_omits_raw_traceback_and_captured_output():
    state = {"phase_outcomes": {}, "failed": False}
    item = SimpleNamespace(
        session=SimpleNamespace(config=SimpleNamespace(_e2e_session_state=state)),
        keywords={"e2e"},
        name="test_synthetic",
    )
    report = SimpleNamespace(
        when="call",
        outcome="failed",
        failed=True,
        longrepr="canary-traceback",
        sections=[("stdout", "canary-captured")],
    )
    hook = e2e_conftest.pytest_runtest_makereport(item, None)
    next(hook)
    with pytest.raises(StopIteration):
        hook.send(SimpleNamespace(get_result=lambda: report))
    assert "canary" not in str(report.longrepr)
    assert not report.sections
    assert state["failed"]


def test_failed_or_incomplete_run_never_calls_matrix_updater(monkeypatch):
    import update_compatibility

    def forbidden_update(**kwargs):
        raise AssertionError("an incomplete run must not publish compatibility")

    monkeypatch.setattr(
        update_compatibility, "update_compatibility_file", forbidden_update
    )
    for complete, exitstatus in ((False, 0), (True, 1)):
        state = _complete_gate_state()
        state.update({"ran": True, "versions": {"network_version": "11.0.104"}})
        items = (
            [
                SimpleNamespace(name=name, keywords={"e2e"})
                for name in REQUIRED_E2E_TESTS
            ]
            if complete
            else []
        )
        session = SimpleNamespace(
            config=SimpleNamespace(_e2e_session_state=state), items=items
        )
        e2e_conftest.pytest_sessionfinish(session, exitstatus)


def test_diagnostic_save_failure_does_not_print_exception_text(monkeypatch, capsys):
    collector = DiagnosticsCollector()

    def fail_write():
        raise OSError("canary-file-secret")

    monkeypatch.setattr(collector, "write", fail_write)
    config = SimpleNamespace(
        _e2e_session_state={"ran": True, "failed": True}, _e2e_diagnostics=collector
    )
    e2e_conftest.pytest_sessionfinish(SimpleNamespace(config=config, items=[]), 1)
    output = capsys.readouterr().out
    assert "canary-file-secret" not in output
    assert "Could not save" in output


@pytest.mark.parametrize("write_enabled, mode", [(False, "read-only"), (True, "full")])
def test_complete_live_run_passes_its_mode_to_matrix_updater(
    monkeypatch, write_enabled: bool, mode: str
):
    import update_compatibility

    calls = []
    monkeypatch.setattr(
        update_compatibility,
        "update_compatibility_file",
        lambda **kwargs: calls.append(kwargs),
    )
    state = _complete_gate_state()
    state.update(
        {
            "ran": True,
            "write_enabled": write_enabled,
            "versions": {"network_version": "11.0.104", "os_version": "6.0.19.36569"},
        }
    )
    if not write_enabled:
        state["phase_outcomes"][WRITE_E2E_TEST]["call"] = "skipped"
    items = [
        SimpleNamespace(name=name, keywords={"e2e"}) for name in REQUIRED_E2E_TESTS
    ]
    e2e_conftest.pytest_sessionfinish(
        SimpleNamespace(config=SimpleNamespace(_e2e_session_state=state), items=items),
        0,
    )
    assert len(calls) == 1
    assert calls[0]["mode"] == mode
