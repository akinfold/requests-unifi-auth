# requests-unifi-auth

[![PYPI](https://img.shields.io/pypi/v/requests-unifi-auth)](https://pypi.org/project/requests-unifi-auth/) [![Last published test coverage](https://akinfold.github.io/requests-unifi-auth/badges/coverage.svg)](https://github.com/akinfold/requests-unifi-auth/actions/workflows/coverage.yml) [![UniFi Network](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/akinfold/requests-unifi-auth/main/badges/unifi-network.json)](https://github.com/akinfold/requests-unifi-auth/blob/main/COMPATIBILITY.md) [![MIT license](https://img.shields.io/badge/License-MIT-blue.svg)](https://github.com/akinfold/requests-unifi-auth/blob/main/LICENSE) [![versions](https://img.shields.io/pypi/pyversions/requests-unifi-auth)](https://pypi.org/project/requests-unifi-auth/) [![CodeFactor](https://www.codefactor.io/repository/github/akinfold/requests-unifi-auth/badge)](https://www.codefactor.io/repository/github/akinfold/requests-unifi-auth) [![Downloads](https://static.pepy.tech/badge/requests-unifi-auth)](https://pepy.tech/project/requests-unifi-auth)

Authenticate requests to the UniFi Web UI API with Python Requests. The handler
manages session cookies and tokens for cross-site request forgery (CSRF)
protection. For a command-line client, see
[uictlapi](https://github.com/akinfold/uictlapi).

## Installation

Use Python 3.10 or later. pip installs Requests, idna, and `urllib3>=2.8.1`.
This guide covers the source tree. Check the [changelog](https://github.com/akinfold/requests-unifi-auth/blob/main/CHANGELOG.md)
for differences from the latest published version.

```bash
python -m pip install requests-unifi-auth
```

Upgrading from an older version? Check the
[upgrade notes](https://github.com/akinfold/requests-unifi-auth/blob/main/CHANGELOG.md)
for changes to Python support, controller addresses, and request retries.

## How login works

1. Send a request to the configured controller. A `401` challenge triggers a
   username and password login at `POST /api/auth/login`. A `403` does not.
2. Login requires HTTP `200` and an unexpired cookie. Each waiting request
   checks the new cookies against its own URL. If login fails or no new
   cookie matches the requested path, you get the original readable `401`.
3. With a matching cookie the handler retries once and returns that response,
   even if it is another `401`. For example, a cookie restricted to
   `/api/auth` does not permit a retry for `/proxy/network/resource`.

The request body must be replayable. Network errors and unsafe redirects
can raise exceptions. See [Security and request behavior](https://github.com/akinfold/requests-unifi-auth/blob/main/README.md#security-and-request-behavior)
before sending writes. The handler implements this Web UI login flow only.
It has no MFA prompt, API key flow, or alternate login endpoint.

## Read the current user

Replace `controller.example` with your controller's host and optional port.
Use a dedicated local account with read access to the site. This example
uses the `default` site and the UniFi OS Network proxy. Check the path and
site on your controller. Use a trusted HTTPS certificate. For a private
certificate authority (CA), set `session.verify` to the path of its PEM
bundle before the first request.

```python
from getpass import getpass

import requests
from requests_unifi_auth import UnifiControllerAuth

controller = "controller.example"
with requests.Session() as session:
    session.auth = UnifiControllerAuth(
        input("Username: "), getpass("Password: "), controller
    )
    response = session.get(
        f"https://{controller}/proxy/network/api/s/default/self",
        timeout=(5, 30),
    )
    response.raise_for_status()
    if response.status_code != 200:
        raise RuntimeError(f"Unexpected HTTP status {response.status_code}")
    print("HTTP 200")
```

The example prints only the status. A successful response from a public
endpoint alone cannot confirm that login worked. The timeout allows five
seconds to connect and 30 seconds between reads. Login and retry can each
take additional time.

For a write example, see [Add a domain to a traffic route](https://github.com/akinfold/requests-unifi-auth/blob/main/docs/traffic-routes.md).
It reads the rule by ID and asks for confirmation before changing it.

## Security and request behavior

### Controller address and TLS

Pass `controller_netloc` as `host[:port]`, without a scheme, path, or user
information. Examples include `controller.example`, `controller.example:8443`,
and `[2001:db8::10]:8443`. The login URL comes from this configuration.
The origin must match the scheme, host, and effective port. The handler
normalizes hostname case, IDNA names, bracketed IPv6 addresses, and default
ports. It sends its cookies and CSRF token only to that origin.

HTTPS is the default. To trust a private certificate authority, set
`session.verify = "/path/to/controller-ca.pem"`. Setting `verify=False`
keeps encryption but disables server identity checks. Plain HTTP requires
both `scheme="http"` and `allow_insecure_http=True` on `UnifiControllerAuth`.
This exposes the password in transit. Use it only in an isolated test
environment with disposable credentials.

### Redirects

The handler raises `UnsafeRedirectError` for redirects to another origin,
including HTTPS to HTTP. Before login it allows a same-origin redirect only
if the handler, request, and redirect response carry no cookie or CSRF state.
A response that sets or deletes a cookie also counts. After the first
successful login, the handler rejects every redirect for that instance,
including redirects on later requests.

These checks run even with `allow_redirects=False`. A Requests authentication
hook cannot see that option or safely replace the session cookie jar during
redirect processing. Inspect the destination and send a separate request if
appropriate. Later response hooks must leave the response URL and `Location`
intact because the handler cannot recheck changes they make.

### Retries and session state

The handler rewinds seekable bodies to their starting position. A generator
or other body that cannot be replayed raises `requests.exceptions.UnrewindableBodyError`
before a retry. If a write times out, check the controller before sending it again.

The handler synchronizes authentication state and can share a login result
across concurrent requests. Requests does not guarantee that sharing one
`Session` across threads is safe.

`Response.history` excludes the internal login response. Requests may also
omit the handled `401` from a redirect chain. Do not rely on history to count
logins. On a login transport error, each caller receives a separate exception
with a generic message. The handler preserves common TLS, timeout, and
connection error categories and omits the login request and response.
Keep local variables, bodies, cookies, tokens, and raw tracebacks private.

### Python API

For normal use, assign `UnifiControllerAuth(username, password, controller_netloc)`
to `Session.auth`. Requests calls the handler and registers its response hook
automatically. Use `auth.is_controller_url(url)` to check an origin.

The optional constructor arguments `max_service_response_bytes` (default
1,048,576) and `service_response_timeout` (default 30 seconds) bound each
challenge, login reply, or rejected redirect read by the handler. Bytes are
counted after decompression. The time limit is checked between chunks and at
the end of the body. Also set a Requests timeout for blocked network reads.
These limits do not bound the final application download.

The following methods support the Requests integration. You do not need to
call them around a session request.

| Method | Effect and return value |
| --- | --- |
| `prepare_request(request)` | Updates cookies and headers in place. Removes any supplied `X-CSRF-Token` and sets the stored token only for the controller and methods other than `GET`, `HEAD`, and `OPTIONS`. Returns `None`. |
| `set_cookie(response)` | Merges controller cookies and CSRF state. Returns `True` only if the controller response has cookies. A token can change even when it returns `False`. |
| `update_csrf_token(response)` | Returns `True` if the controller sent `X-Updated-CSRF-Token`. An empty value clears the token. |
| `authorize(response, **kwargs)` | Consumes and closes a controller response, then attempts login or reuses a concurrent result. Returns a success flag. Transport errors can propagate. |
| `handle_401(response, **kwargs)` | Processes the response, checks redirects, and returns the original response or the single retry response. |

## Compatibility

A complete read-only run can update the local [compatibility matrix](https://github.com/akinfold/requests-unifi-auth/blob/main/COMPATIBILITY.md).
If you enable writes, the temporary group and cleanup checks must also pass.
A row marked only `e2e` leaves the mode unknown. The badge shows the highest
passing Network version in the table. These results cover the library's
authentication checks. Traffic routes and the CLI need separate checks.

## Live end-to-end tests

Start with the [offline tests](https://github.com/akinfold/requests-unifi-auth/blob/main/docs/testing.md#run-the-offline-suite).
Before you use the [example configuration](https://github.com/akinfold/requests-unifi-auth/blob/main/e2e.config.example.env),
read the [live test setup](https://github.com/akinfold/requests-unifi-auth/blob/main/docs/testing.md#prepare-for-live-tests).
Certificate verification is enabled by default. For a private CA, set
`UNIFI_E2E_CA_BUNDLE` to the PEM bundle path. Keep the host, user, and
password together in one profile. Start with `UNIFI_E2E_SKIP_WRITE=true`.
Review the matrix and badge changes before committing them.

## Report a problem

- [Report a bug](https://github.com/akinfold/requests-unifi-auth/issues/new?template=bug.md) or
  [report a live test failure](https://github.com/akinfold/requests-unifi-auth/issues/new?template=e2e-failure.md).
  Include versions, synthetic steps, and the expected and actual status.
  Keep configuration files, screenshots, raw output, and diagnostics private.
- [Report a potential vulnerability privately](https://github.com/akinfold/requests-unifi-auth/security/advisories/new).
  See the [security policy](https://github.com/akinfold/requests-unifi-auth/blob/main/SECURITY.md)
  for what to include.
