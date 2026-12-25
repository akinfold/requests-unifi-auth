"""Disposable live write probe with verified cleanup."""

from __future__ import annotations

import re

from typing import Any, Dict, Iterable, Optional, Set
from urllib.parse import quote

import requests

from .diagnostics import DiagnosticsCollector

WRITE_COLLECTION_PATH = "/proxy/network/api/s/default/rest/usergroup"


def _response_payload(response: requests.Response) -> Optional[Dict[str, Any]]:
    if not response.content:
        return None
    try:
        payload = response.json()
    except ValueError:
        return None
    return payload if isinstance(payload, dict) else None


def _object_ids(
    payload: Optional[Dict[str, Any]], names: Optional[Set[str]] = None
) -> Set[str]:
    if payload is None:
        return set()
    data = payload.get("data")
    if not isinstance(data, list):
        return set()
    object_ids = set()
    for item in data:
        if not isinstance(item, dict):
            continue
        if names is not None and item.get("name") not in names:
            continue
        object_id = item.get("_id") or item.get("id")
        if names is not None and not object_id:
            raise AssertionError("a matching disposable object has no identifier")
        if object_id:
            if not isinstance(object_id, str) or not re.fullmatch(
                r"[A-Za-z0-9_-]{1,128}", object_id
            ):
                raise AssertionError("a disposable object has an invalid identifier")
            object_ids.add(object_id)
    return object_ids


def _assert_application_success(
    response: requests.Response,
    payload: Optional[Dict[str, Any]],
    operation: str,
) -> None:
    if not 200 <= response.status_code < 300:
        raise AssertionError(
            f"{operation} returned unexpected HTTP status {response.status_code}"
        )
    if payload is None and response.content:
        raise AssertionError(f"{operation} returned a non-JSON response")
    meta = payload.get("meta") if payload is not None else None
    if isinstance(meta, dict) and meta.get("rc") not in (None, "ok"):
        raise AssertionError(f"{operation} returned an application-level error")


def _recorded_request(
    session: requests.Session,
    diagnostics: DiagnosticsCollector,
    method: str,
    url: str,
    *,
    verify_ssl: bool | str,
    label: str,
    json: Optional[Dict[str, Any]] = None,
) -> requests.Response:
    response = session.request(
        method,
        url,
        json=json,
        verify=verify_ssl,
        timeout=30,
    )
    diagnostics.record_response(label, response)
    return response


def _inventory(
    session: requests.Session,
    diagnostics: DiagnosticsCollector,
    collection_url: str,
    verify_ssl: bool | str,
    label: str,
) -> Dict[str, str]:
    response = _recorded_request(
        session,
        diagnostics,
        "GET",
        collection_url,
        verify_ssl=verify_ssl,
        label=label,
    )
    payload = _response_payload(response)
    _assert_application_success(response, payload, label)
    if payload is None or not isinstance(payload.get("data"), list):
        raise AssertionError("disposable write inventory is invalid")
    data = payload["data"]
    # This endpoint returns a complete collection. Reject advertised pagination
    # rather than interpreting a partial page as proof of absence.
    for metadata in (payload, payload.get("meta", {})):
        if not isinstance(metadata, dict):
            raise AssertionError("disposable write inventory metadata is invalid")
        if any(
            metadata.get(key)
            for key in ("has_more", "hasMore", "next", "next_page", "offset", "start")
        ):
            raise AssertionError("disposable write inventory is incomplete")
        for key in ("total", "total_count", "totalCount", "count"):
            if key in metadata and metadata[key] != len(data):
                raise AssertionError("disposable write inventory is incomplete")
    inventory: Dict[str, str] = {}
    for item in data:
        if not isinstance(item, dict):
            raise AssertionError(
                "disposable write inventory contains an invalid object"
            )
        object_id = item.get("_id") or item.get("id")
        if (
            not isinstance(object_id, str)
            or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", object_id)
            or object_id in inventory
            or not isinstance(item.get("name"), str)
        ):
            raise AssertionError(
                "disposable write inventory contains an invalid identifier or name"
            )
        inventory[object_id] = item["name"]
    return inventory


def _matching_object_ids(
    session: requests.Session,
    diagnostics: DiagnosticsCollector,
    collection_url: str,
    names: Set[str],
    verify_ssl: bool | str,
    label: str,
) -> Set[str]:
    inventory = _inventory(session, diagnostics, collection_url, verify_ssl, label)
    return {object_id for object_id, name in inventory.items() if name in names}


def _cleanup_objects(
    session: requests.Session,
    diagnostics: DiagnosticsCollector,
    collection_url: str,
    names: Set[str],
    known_ids: Iterable[str],
    verify_ssl: bool | str,
    baseline_ids: Set[str],
) -> None:
    cleanup_errors = []
    authorized_ids = set(known_ids)
    try:
        inventory = _inventory(
            session,
            diagnostics,
            collection_url,
            verify_ssl,
            "disposable write cleanup discovery",
        )
        matches = {object_id for object_id, name in inventory.items() if name in names}
        if len(authorized_ids) > 1 or len(matches) > 1 or authorized_ids & baseline_ids:
            raise AssertionError("disposable object ownership is ambiguous")
        if authorized_ids and matches - authorized_ids:
            raise AssertionError("disposable object ownership is ambiguous")
        if not authorized_ids and matches:
            # The preflight excluded both unique names. A single new object is
            # recoverable after a lost create response; baseline objects are not.
            if matches & baseline_ids:
                raise AssertionError("disposable object predates this run")
            authorized_ids = matches
    except Exception:  # noqa: BLE001 - uncertainty never grants permission to delete
        diagnostics.notes.append("disposable write cleanup could not be verified")
        raise AssertionError(
            "disposable write cleanup discovery or ownership failed"
        ) from None

    for object_id in sorted(authorized_ids):
        try:
            response = _recorded_request(
                session,
                diagnostics,
                "DELETE",
                f"{collection_url}/{quote(object_id, safe='')}",
                verify_ssl=verify_ssl,
                label="disposable write cleanup delete",
            )
            _assert_application_success(
                response,
                _response_payload(response),
                "disposable write cleanup delete",
            )
        except Exception:  # noqa: BLE001 - still verify whether deletion took effect
            cleanup_errors.append("delete failed for a disposable object")

    try:
        inventory = _inventory(
            session,
            diagnostics,
            collection_url,
            verify_ssl,
            "disposable write cleanup verification",
        )
        if authorized_ids & inventory.keys() or any(
            name in names for name in inventory.values()
        ):
            cleanup_errors.append("a disposable object still exists after cleanup")
    except Exception:  # noqa: BLE001 - absence must be observed in a full inventory
        cleanup_errors.append("verification failed")
    if cleanup_errors:
        diagnostics.notes.append("disposable write cleanup could not be verified")
        raise AssertionError(
            "disposable write cleanup failed: " + "; ".join(cleanup_errors)
        )


def run_disposable_write_round_trip(
    session: requests.Session,
    diagnostics: DiagnosticsCollector,
    base_url: str,
    verify_ssl: bool | str,
    unique_name: str,
) -> None:
    """Create, update, delete, and verify absence of an inert user group."""
    collection_url = f"{base_url}{WRITE_COLLECTION_PATH}"
    updated_name = f"{unique_name}-updated"
    names = {unique_name, updated_name}
    known_ids: Set[str] = set()
    baseline = _inventory(
        session,
        diagnostics,
        collection_url,
        verify_ssl,
        "disposable write preflight",
    )
    if any(name in names for name in baseline.values()):
        raise AssertionError("disposable write names already exist")
    create_payload = {
        "name": unique_name,
        "qos_rate_max_down": -1,
        "qos_rate_max_up": -1,
    }
    try:
        response = _recorded_request(
            session,
            diagnostics,
            "POST",
            collection_url,
            verify_ssl=verify_ssl,
            label="disposable write create",
            json=create_payload,
        )
        payload = _response_payload(response)
        # Capture an identifier before assertions so even an inconsistent error
        # response cannot bypass cleanup.
        known_ids.update(_object_ids(payload, {unique_name}))
        if known_ids & baseline.keys():
            raise AssertionError("create returned an object that predates this run")
        _assert_application_success(response, payload, "disposable write create")
        if not known_ids:
            known_ids.update(
                _matching_object_ids(
                    session,
                    diagnostics,
                    collection_url,
                    {unique_name},
                    verify_ssl,
                    "disposable write create verification",
                )
            )
        if known_ids & baseline.keys():
            raise AssertionError("create discovered an object that predates this run")
        if len(known_ids) != 1:
            raise AssertionError("create did not produce exactly one disposable object")

        object_id = next(iter(known_ids))
        update_payload = dict(create_payload, name=updated_name)
        response = _recorded_request(
            session,
            diagnostics,
            "PUT",
            f"{collection_url}/{quote(object_id, safe='')}",
            verify_ssl=verify_ssl,
            label="disposable write update",
            json=update_payload,
        )
        payload = _response_payload(response)
        returned_ids = _object_ids(payload, {updated_name})
        if returned_ids and returned_ids != {object_id}:
            raise AssertionError("update returned an unexpected disposable object")
        _assert_application_success(response, payload, "disposable write update")
        visible_ids = _matching_object_ids(
            session,
            diagnostics,
            collection_url,
            {updated_name},
            verify_ssl,
            "disposable write update verification",
        )
        if object_id not in visible_ids:
            raise AssertionError("updated disposable object was not observed")
    finally:
        _cleanup_objects(
            session,
            diagnostics,
            collection_url,
            names,
            known_ids,
            verify_ssl,
            set(baseline),
        )
