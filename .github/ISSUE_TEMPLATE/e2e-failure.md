---
name: E2E failure
about: Report a problem with the live authentication tests
title: "[E2E] "
---

For a suspected vulnerability, [report privately](https://github.com/akinfold/requests-unifi-auth/security/advisories/new).

**Do not paste the generated issue body or attach e2e-diagnostics.md.**
Even redacted output can contain private identifiers or details from an earlier
run. Use synthetic values. Omit credentials, configuration files, cookies,
tokens, hosts, addresses, site names, resource IDs, complete URLs, screenshots,
and raw requests or responses.

## Environment

- Package, Python, and Requests versions and installation method
- UniFi Network and UniFi OS versions, or `unknown`
- Test mode (read-only or write enabled) and TLS verification setting

## Reproduction and outcome

- Which tests did you select? How many passed, failed, and skipped?
- Which step failed? Describe the expected and actual behavior and HTTP
  status codes, if available.
- For a write run, did the cleanup check pass? Did you verify the result
  separately? Omit group names and IDs.
