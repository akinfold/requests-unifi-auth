# Security policy

## Report a vulnerability

[Send a private report for requests-unifi-auth](https://github.com/akinfold/requests-unifi-auth/security/advisories/new).
Keep suspected vulnerabilities out of public issues. If a problem affects
only the command-line client, use the
[private uictlapi channel](https://github.com/akinfold/uictlapi/security/advisories/new).
If the cause is unclear, describe which packages were involved in one
private report.

Include the following information when available.

- The affected package, Requests, and Python versions and how you installed them.
- Synthetic steps that reproduce the problem, the expected behavior, and
  what happened instead.
- The possible impact and any safe workaround you have verified.

Use placeholders for hosts, site names, resource IDs, and query values.
Do not include credentials, cookies, CSRF tokens, full requests or responses,
configuration files, tracebacks, screenshots, or live test diagnostics.
An exception can retain the request that triggered it, including a login body.

## Versions

Report the version you used, even if it is older. If safe, check whether
the problem also occurs with the [latest release](https://github.com/akinfold/requests-unifi-auth/releases/latest).
You can report a problem without repeating a risky operation. Consult the
[changelog](CHANGELOG.md) for upgrade requirements. The project has no
published backport schedule.

## Other problems

For ordinary [bugs](https://github.com/akinfold/requests-unifi-auth/issues/new?template=bug.md)
and [live test failures](https://github.com/akinfold/requests-unifi-auth/issues/new?template=e2e-failure.md),
use a public issue with synthetic inputs. Read the
[testing guide](docs/testing.md#review-the-result) before sharing any details.
