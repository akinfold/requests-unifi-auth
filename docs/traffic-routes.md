# Add a domain to a traffic route

**This example changes routing for devices covered by the rule.** Start
with the [read-only example](../README.md#read-the-current-user).
Work on a test site, use an account with only the permissions you need,
and keep a protected backup of the original rule so you can restore it.

The example assumes the Network Web UI uses
`/proxy/network/v2/api/site/default/trafficroutes` and accepts an updated
rule at `PUT …/trafficroutes/{id}`. Check the site, URL, request fields, and
response format for your version before running it. The library's
[compatibility tests](../COMPATIBILITY.md) do not exercise this endpoint.

## Identify the rule

Find the intended rule in the Web UI and check its ID against the response
to the list request. The order can change. This shortened example shows only
the fields relevant to the selection and update.

```json
[
  {
    "_id": "sample-route-1",
    "description": "Example domain rule",
    "matching_target": "DOMAIN",
    "domains": [
      {"domain": "example.com", "port_ranges": [], "ports": []}
    ]
  }
]
```

Do not send this shortened object. A full `PUT` can replace other fields
and overwrite concurrent edits. Schedule the change when nobody else is
editing the rule. Check that empty `port_ranges` and `ports` are appropriate
for the new entry.

## Confirm and verify the change

Replace the host, site, and example domain as needed. Run this in a private
terminal. Enter the rule ID you checked above. Press Enter at the confirmation
prompt to stop before the write.

```python
from getpass import getpass
import re

import requests
from requests_unifi_auth import UnifiControllerAuth

controller = "controller.example"
routes = f"https://{controller}/proxy/network/v2/api/site/default/trafficroutes"
domain = "app.example.com"
timeout = (5, 30)


def read_rule(session, rule_id):
    if not re.fullmatch(r"[A-Za-z0-9_-]+", rule_id):
        raise ValueError("Expected a single rule ID")
    response = session.get(routes, timeout=timeout)
    response.raise_for_status()
    if response.status_code != 200 or not response.content.strip():
        raise ValueError("Expected HTTP 200 with a list of rules")
    rules = response.json()
    if not isinstance(rules, list) or not all(isinstance(r, dict) for r in rules):
        raise ValueError("Unexpected rule list")
    matches = [r for r in rules if r.get("_id") == rule_id]
    if len(matches) != 1:
        raise ValueError("Expected exactly one rule with that ID")
    rule = matches[0]
    entries = rule.get("domains")
    if rule.get("matching_target") != "DOMAIN" or not isinstance(entries, list):
        raise ValueError("Expected a domain rule with a domains list")
    for entry in entries:
        if not (
            isinstance(entry, dict)
            and isinstance(entry.get("domain"), str)
            and entry["domain"].strip()
            and isinstance(entry.get("port_ranges"), list)
            and isinstance(entry.get("ports"), list)
        ):
            raise ValueError("Unexpected domain entry")
    return rule


def contains_domain(rule):
    target = domain.rstrip(".").casefold()
    return any(
        item["domain"].strip().rstrip(".").casefold() == target
        for item in rule["domains"]
    )


def add_domain(session, rule_id):
    original = read_rule(session, rule_id)
    if contains_domain(original):
        print("Domain already present. No change.")
        return
    print(f"Add {domain} to rule {rule_id} on {controller}?")
    if input("Type APPLY to continue: ") != "APPLY":
        print("Cancelled.")
        return
    if read_rule(session, rule_id) != original:
        raise RuntimeError("The rule changed. Review it again.")
    entry = {"domain": domain, "port_ranges": [], "ports": []}
    updated = {**original, "domains": [*original["domains"], entry]}
    response = session.put(f"{routes}/{rule_id}", json=updated, timeout=timeout)
    response.raise_for_status()
    if response.status_code not in (200, 204):
        raise RuntimeError(f"Unexpected PUT status {response.status_code}")
    if not contains_domain(read_rule(session, rule_id)):
        raise RuntimeError("The controller did not confirm the change")
    print("Verified the domain on the selected rule.")


with requests.Session() as session:
    session.auth = UnifiControllerAuth(
        input("Username: "), getpass("Password: "), controller
    )
    add_domain(session, input("Rule ID: ").strip())
```

The second read catches changes made while you confirm. It cannot prevent
changes between that read and the write. The script accepts an empty `204`
response and checks the result with a fresh `GET`. If the write times out or
verification fails, inspect the rule before trying again. Compare the other
settings with your backup and restore them if needed. Keep rule contents,
identifiers, and error output out of public reports.
