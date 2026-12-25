# Testing requests-unifi-auth

## Run the offline suite

From the repository root, use Python 3.10 or later. These commands use a
POSIX shell. The default pytest selection excludes live tests, as does CI.

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -e ".[test]"
.venv/bin/python -m pytest
```

## Prepare for live tests

Live tests contact a real controller. Use a test environment and a dedicated
local account with read access to Network on the `default` site. Do not use
an owner or Super Admin account. The suite deliberately tries one incorrect
password. Check your account lockout policy before running it.

Certificate verification is enabled by default in the loader, setup script,
and [example configuration](../e2e.config.example.env). Use HTTPS with a
certificate trusted by Requests. For a private CA, set `UNIFI_E2E_CA_BUNDLE`
to a PEM bundle path in the selected profile. The script prompts for this
optional path. `REQUESTS_CA_BUNDLE` is also supported through Requests.
`UNIFI_E2E_VERIFY_SSL` takes a strict boolean. Explicitly setting it to `false`
emits a warning; do not disable verification when sending credentials to an
untrusted endpoint. The suite suppresses the dependency's warning containing
the host, while retaining the safe configuration warning.

### Create a private profile

Use a private directory outside the clone and any synced folder. The setup
script prompts for the host, username, password, TLS verification, and
permission to write. Enter your own `host[:port]`, keep TLS
verification enabled, and leave writes disabled. The script can enable writes at
setup time if you choose that option.

```bash
profile="$HOME/.config/requests-unifi-auth/lab.env"
UNIFI_E2E_CONFIG="$profile" bash scripts/init_e2e_config.sh
```

The script writes the file with mode `0600`. Keep it readable only by its
owner. Open it privately to confirm the host, account, and flags. Avoid
printing or sourcing the file.

A variable set before a command applies only to that command. Pass the same
`UNIFI_E2E_CONFIG` path again when running pytest. An explicit profile that is
missing or unsafe causes an error; the loader never falls back to another
profile. Without an explicit path, the default is
`$XDG_CONFIG_HOME/requests-unifi-auth/e2e.env` or
`$HOME/.config/requests-unifi-auth/e2e.env` when XDG is unset.

Provide the host, username, and password together from one file or as a
complete set of environment variables. A partial environment set is rejected.
A complete environment set does not inherit TLS or write settings from a
file. Environment flags can override the selected file, but
`UNIFI_E2E_SKIP_WRITE=true` in either source forbids writes. Unknown boolean
values cause an error before any request. Host values must identify an HTTPS
origin without embedded credentials, a path, query parameters, or a fragment.

## Run the read-only checks

Use the environment you set up for offline tests. The subshell below stops
if the selected file is missing, unreadable, or a symlink. It clears inherited
credentials and explicitly disables writes. `UNIFI_E2E_SKIP_WRITE=true`
takes precedence over `UNIFI_E2E_ENABLE_WRITE=true`.

```bash
(
  profile="$HOME/.config/requests-unifi-auth/lab.env"
  test -f "$profile" && test -r "$profile" && test ! -L "$profile" || exit 1
  unset UNIFI_E2E_HOST UNIFI_E2E_USERNAME UNIFI_E2E_PASSWORD
  UNIFI_E2E_CONFIG="$profile" UNIFI_E2E_VERIFY_SSL=true \
    UNIFI_E2E_SKIP_WRITE=true UNIFI_E2E_ENABLE_WRITE=false \
    .venv/bin/python -m pytest -m e2e
)
```

Expect four passes and one skip. Missing credentials can skip the live
checks, so check the counts even when pytest exits successfully.

## Optionally test writes

Only proceed after the read-only checks pass. Confirm the selected host
again. The account also needs permission to create, rename, and delete user
groups on the test site. The following command enables writes for this run.

```bash
(
  profile="$HOME/.config/requests-unifi-auth/lab.env"
  test -f "$profile" && test -r "$profile" && test ! -L "$profile" || exit 1
  unset UNIFI_E2E_HOST UNIFI_E2E_USERNAME UNIFI_E2E_PASSWORD
  UNIFI_E2E_CONFIG="$profile" UNIFI_E2E_VERIFY_SSL=true \
    UNIFI_E2E_SKIP_WRITE=false UNIFI_E2E_ENABLE_WRITE=true \
    .venv/bin/python -m pytest -m e2e
)
```

Expect five passes. The write test creates an unassigned group, renames it,
deletes it, and checks for its known ID and both expected names in the full
collection. A preflight inventory excludes existing names and IDs from
recovery. If a create response is lost, cleanup can recover a single new
object under the unique test name. Multiple matches, incomplete inventory,
or uncertain ownership fail cleanup without deleting candidates. A surviving
known ID fails verification even if its name changed. This check depends on
the endpoint returning a complete inventory; advertised pagination or an
inconsistent total is rejected. Check the controller for a
leftover group, especially after an interruption or a cleanup error. Confirm
its identity before removing it. Revoke any extra permissions after the test.

## Review the result

A complete run in either mode can update two files locally. Check the
[criteria and recording instructions](../COMPATIBILITY.md#how-the-table-changes)
and inspect both changes before committing anything.

```bash
git diff -- COMPATIBILITY.md badges/unifi-network.json
```

If a run is incomplete, pytest may write `e2e-diagnostics.md` and print a
suggested issue body. This can happen even after a successful subset of the
tests. An early exit may leave an older file in place. Check its timestamp.

The report uses route templates, numeric versions of bounded length, known
operation labels, and header-presence flags. Unknown paths and versions are
reported as unavailable; object IDs and raw exception text are omitted.
Diagnostic files are replaced atomically with mode `0600`. Failed live-test
reports omit raw tracebacks and captured output. The report is a bounded
summary, not a full log or proof that an interrupted operation did not run.

**Keep both the file and the suggested text private until reviewed.** For a
[live test report](https://github.com/akinfold/requests-unifi-auth/issues/new?template=e2e-failure.md),
write a short reproduction with synthetic values and status codes. For a
possible vulnerability, [report privately](../SECURITY.md).
