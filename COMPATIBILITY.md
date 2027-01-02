# Compatibility

Each row records a passing live test run for one combination of package,
UniFi Network, and UniFi OS versions. The badge shows the highest numeric
Network version with a passing result. It does not imply support for every
earlier release. These checks cover authentication. They do not establish
compatibility with the traffic route API or [uictlapi](https://github.com/akinfold/uictlapi/blob/main/README.md#compatibility-and-upgrades).

## What the results mean

- **read-only** covers login after a `401`, reuse of session cookies,
  rejection of a wrong password, and CSRF handling on a prepared `POST`.
  The suite sends login requests but does not send that prepared `POST`.
- **full** also covers creating, renaming, and deleting a temporary user
  group, followed by verification of known IDs and both expected names in a
  complete inventory. Ambiguous ownership or incomplete inventory fails the run.
- **write + cleanup** is a historical result. It covers creating, renaming,
  and deleting a temporary user group. The cleanup check looks for the expected names.
  It cannot rule out a group that survives under another name.
- **e2e** alone means the run passed but the recorded result does not
  identify the mode. **unknown** in a version column means the version
  was unavailable.

| Package | UniFi Network | UniFi OS | Date (UTC) | Result | Notes |
|---|---|---|---|---|---|
| 0.3.0 | 11.1.65 | 6.0.19.36569 | 2027-01-02 | pass | full |
| 0.3.0 | 11.1.65 | 6.0.19.36569 | 2027-01-02 | pass | read-only |
| 0.3.0 | 11.0.104 | 6.0.19.36569 | 2026-12-01 | pass | e2e |
| 0.3.0 | 10.6.109 | 5.1.34.34103 | 2026-11-01 | pass | e2e |
| 0.2.1 | 10.6.106 | 5.1.33.34087 | 2026-10-01 | pass | read-only |
| 0.2.0 | 10.6.101 | 5.1.33.34087 | 2026-09-13 | pass | write + cleanup |
| 0.1.5 | 10.6.101 | 5.1.33.34087 | 2026-09-12 | pass | e2e |
| 0.1.5 | 10.5.67 | unknown | 2026-08-23 | pass | e2e |
| 0.1.4 | 10.5.67 | unknown | 2026-08-23 | pass | e2e |

## How the table changes

[Run the live suite](docs/testing.md#run-the-read-only-checks) with all
five tests selected. A complete read-only run can update the local matrix.
The four required tests must pass setup, execution, and teardown. Only the
disabled write test may be skipped. When writes are enabled, the write and
cleanup checks must pass too. An incomplete selection, a test failure, or a
nonzero exit status prevents the update.

The updater records a separate row and UTC date for each mode and version
combination. A new `read-only` result does not replace a `full` result, or the
reverse. Repeating the same mode updates its date. Historical `e2e` and
`write + cleanup` rows retain their original meaning; they do not establish
the newer cleanup guarantee. A failed or incomplete run changes neither the
matrix nor the badge. The badge still shows the highest tested numeric Network
version from any passing mode, including read-only and historical results.
Review both files before committing. Publish only results you can confirm.
