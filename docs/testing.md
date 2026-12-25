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

**Enable certificate verification before you send credentials.** Use HTTPS
with a certificate trusted by Requests. The setup prompt and
[example configuration](../e2e.config.example.env) default to disabled
verification. The live suite suppresses insecure certificate warnings.
Set `UNIFI_E2E_VERIFY_SSL=true`. This option takes a boolean, not a path.
If your controller uses a private CA, configure Requests to trust its PEM
bundle with `REQUESTS_CA_BUNDLE` before you run pytest.

### Create a private profile

Use a private directory outside the clone and any synced folder. The setup
script prompts for the host, username, password, TLS verification, and
permission to write. Enter your own `host[:port]`, answer `true` for TLS
verification, and leave writes disabled. The script can enable writes at
setup time if you choose that option.

```bash
profile="$HOME/.config/requests-unifi-auth/lab.env"
UNIFI_E2E_CONFIG="$profile" bash scripts/init_e2e_config.sh
```

The script writes the file with mode `0600`. Keep it readable only by its
owner. Open it privately to confirm the host, account, and flags. Avoid
printing or sourcing the file.

A variable set before a command applies only to that command. Pass the same
`UNIFI_E2E_CONFIG` path again when running pytest. If the selected file is
missing, the loader can fall back to `$XDG_CONFIG_HOME/requests-unifi-auth/e2e.env`
or, when XDG is unset, `$HOME/.config/requests-unifi-auth/e2e.env`.
Nonempty environment variables override individual file values. An old host
override can send credentials to a different controller.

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
deletes it, and checks for its expected names. Check the controller for a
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

**Keep both the file and the suggested text private.** Redaction can leave
identifiers in URL paths and other environment details. For a
[live test report](https://github.com/akinfold/requests-unifi-auth/issues/new?template=e2e-failure.md),
write a short reproduction with synthetic values and status codes. For a
possible vulnerability, [report privately](../SECURITY.md).
