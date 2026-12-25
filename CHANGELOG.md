# Changelog

These notes cover changes relevant to users upgrading from 0.1.4 or later.
See the [tags](https://github.com/akinfold/requests-unifi-auth/tags) for earlier releases.

## Unreleased

- Require `urllib3>=2.8.1` and bound decoded service responses to 1 MiB and
  30 seconds by default. Both limits are configurable.
- Give each caller a separate login error without the credential-bearing
  request, response, or original exception chain.
- Return the original `401` when no login cookie matches the requested path.
- Verify TLS by default in live tests. Keep credentials in one profile, limit
  diagnostic output, and check object ownership before cleanup.
- Track read-only and full test dates separately in the compatibility matrix.

- Added a read-only quick start and a separate example for updating a traffic
  route by ID.
- Clarified live test permissions, certificate verification, and the difference
  between read-only results and write checks.
- Added private reporting instructions and public issue templates.

## [0.3.0](https://github.com/akinfold/requests-unifi-auth/releases/tag/v0.3.0) (2026-10-04)

- **Use Python 3.10 or later.** Python 3.8 and 3.9 are no longer supported.
  Create a new environment with a supported interpreter before upgrading.
  [uictlapi 0.2.0](https://github.com/akinfold/uictlapi/blob/main/CHANGELOG.md)
  requires `requests-unifi-auth>=0.3.0`.
- Authentication behavior is unchanged from 0.2.1. If you are upgrading
  from 0.1.x, also review the 0.2.0 changes below.

## [0.2.1](https://github.com/akinfold/requests-unifi-auth/tree/v0.2.1) (2026-09-13)

- Source builds use Hatchling in place of setuptools. This packaging change
  leaves the authentication flow and runtime dependencies unchanged.

## [0.2.0](https://github.com/akinfold/requests-unifi-auth/releases/tag/v0.2.0) (2026-09-13)

### Before upgrading from 0.1.x

- Update dependency pins to allow `requests>=2.32.4` and `idna>=3.15`.
- Pass only `host[:port]` as `controller_netloc`. Existing three-argument
  calls use HTTPS. The request scheme, normalized host, and effective port
  must match the configured controller. Migrate HTTP endpoints to HTTPS.
  Plain HTTP requires both `scheme="http"` and `allow_insecure_http=True`.
- Use the final controller URL. Cross-origin redirects and redirects carrying
  authentication state now raise `UnsafeRedirectError`, even when automatic
  redirect following is disabled.
- Use replayable bodies. After a `401` the handler can retry once. A stream
  that cannot rewind can raise `UnrewindableBodyError`. Check the controller
  before manually repeating a write.
- Let the handler manage cookies and `X-CSRF-Token`. Login requires HTTP
  `200` and a usable cookie. The handler shares login results across
  concurrent requests and clears the token on an empty update header.

Check [request behavior](README.md#security-and-request-behavior) and try
a [read-only request](README.md#read-the-current-user) before restoring
write access.

## [0.1.5](https://github.com/akinfold/requests-unifi-auth/tree/v0.1.5) (2026-08-23)

- Login can succeed without an initial CSRF token. Later responses can
  supply a new token.
- Added live authentication tests and a [compatibility matrix](COMPATIBILITY.md).
