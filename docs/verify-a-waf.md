# Verify a rule in your WAF: ten minutes, no traffic touched

Nine of the ten WAFs are written from the vendors' documentation, and nobody has pasted their rules into the product. This page is for whoever has one of four of them at hand. Each check takes about ten minutes, changes no live traffic, and answers a question the documentation leaves open.

For any other WAF, run `oaw demo --waf <id>` or the command below with its id, paste the rule into a test policy and report the same way.

## What was already checked without the product

`python tools/check_waf_schemas.py` (after `pip install -e .`) compiles every combination of conditions and actions and compares it with the definition each vendor publishes on GitHub. Run on 1 January 2027:

| WAF | Rules compiled | Result |
| --- | --- | --- |
| AWS WAF | 124 | Agree with the definition |
| Google Cloud Armor | 93 | Agree. The CEL expression inside is not parsed |
| Azure Front Door (API 2026-04-01) | 60 | Agree |
| Azure Application Gateway (API 2025-03-01) | 21 | Agree |
| Akamai | 7 | Agree |
| Imperva | 9 | One difference: `enabled` is not in the definition (Imperva's Terraform provider sends it to the same endpoint) |

Fastly, F5 Distributed Cloud and F5 BIG-IP are not covered. Agreeing with a definition is **not** being accepted by the product: free text, such as the CEL expression or the order of values, is not judged, and a product can refuse what its definition allows. That is why a report from the real thing is still needed.

## Before you start

- Work in a test namespace, site, configuration or policy. Never in one that serves production.
- The rules below name network AS64500, which is reserved for documentation: no real visitor comes from it. Even saved, they match nobody.
- Every step uses the action that only logs, and no step attaches or activates anything, unless it is marked optional and lab only.
- Delete what you created at the end. Each section says what.
- The dates in the examples are fixed. Print a fresh rule, valid for the next 24 hours, with the command of each section (it needs `pip install -e .` in a clone of this repository and calls nothing).

## What to report

Open a [WAF verification issue](https://github.com/psiquis/open-autonomous-waf/issues/new?template=waf_verification.yml) with:

1. The product, plan or tier, and the date.
2. Accepted, accepted with changes, or rejected. If the product changed or rejected something, the exact error text and the rule as the product saved it.
3. The answers to the questions of your section, numbered as here.
4. Screenshots help. Blank out account ids, tenant names, domains and addresses.

"I could not find that screen" is a useful answer too: the console paths here come from the documentation.

<!-- f5_xc -->
## F5 Distributed Cloud

Why it matters most: by default OAW writes `NEXT_POLICY` with `log_rule_evaluation: true`, which F5's guide describes as observing only. If F5 dropped that flag, matching traffic would leave the policy and skip its later DENY rules. See [the F5 page](waf/f5_xc.md).

```bash
python -c "from oaw.model import Rule; from oaw.waf import compile_rule; print(compile_rule(Rule.of({'asn': 64500, 'ua': 'python-requests/', 'method': 'POST'}), 'f5_xc', name='oaw-verify').body)"
```

```json
{
  "metadata": {
    "name": "oaw-verify"
  },
  "spec": {
    "action": "NEXT_POLICY",
    "expiration_timestamp": "2027-01-16T09:00:00Z",
    "waf_action": {
      "none": {}
    },
    "any_client": {},
    "any_ip": {},
    "log_rule_evaluation": true,
    "asn_list": {
      "as_numbers": [
        64500
      ]
    },
    "headers": [
      {
        "name": "User-Agent",
        "item": {
          "regex_values": [
            ".*python-requests/.*"
          ]
        }
      }
    ],
    "http_method": {
      "methods": [
        "POST"
      ]
    }
  }
}
```

Steps:

1. Console > Multi-Cloud App Connect > a **test namespace** > Security > Service Policies > Service Policies > Add Service Policy. Choose a custom rule list.
2. Open the JSON view of the form, if it has one, and paste the rule as one element of `rule_list.rules`. If there is no JSON view, add a rule by hand with the same values: action Next Policy, Log Rule Evaluation ticked, ASN 64500, a User-Agent header matching the regular expression, method POST, the expiration timestamp.
3. Save. **Do not attach the policy to a load balancer and do not add it to the namespace's active service policies.** Unattached, it sees no traffic.
4. Open the saved rule again and look at it.
5. Delete the policy.

Questions:

1. Was the JSON accepted as pasted? If not, which field did F5 reject or ask for?
2. Did F5 ask for `challenge_action`? Which values did it offer, and which is the default?
3. After saving, does the rule show **Log Rule Evaluation** ticked? Does it show the expiration date?
4. Is the action stored as `NEXT_POLICY`? Copy the saved rule from the JSON view.
5. Add a JA4 condition in the form (any value) and copy the JSON it produces: is the field `ja4_tls_fingerprint` with `exact_values`?
6. Optional, on a lab load balancer only: put a rule that denies everything after this one in the same policy, attach it, and send one request that matches. Does it reach the deny rule (the flag is honoured) or skip it? Detach and delete afterwards.

<!-- akamai -->
## Akamai App & API Protector

Why: the rule body has never been sent to Akamai, and one look at the Path condition in the console would let OAW use the path. See [the Akamai page](waf/akamai.md).

```bash
python -c "from oaw.model import Rule; from oaw.waf import compile_rule; print(compile_rule(Rule.of({'asn': 64500, 'ua': 'python-requests/', 'method': 'POST'}), 'akamai', name='oaw-verify').body)"
```

```json
{
  "name": "oaw-verify",
  "operation": "AND",
  "structured": true,
  "tag": [
    "oaw"
  ],
  "conditions": [
    {
      "type": "asNumberMatch",
      "positiveMatch": true,
      "value": [
        "64500"
      ]
    },
    {
      "type": "requestHeaderMatch",
      "positiveMatch": true,
      "name": [
        "User-Agent"
      ],
      "value": [
        "*python-requests/*"
      ],
      "valueWildcard": true,
      "valueCase": true
    },
    {
      "type": "requestMethodMatch",
      "positiveMatch": true,
      "value": [
        "POST"
      ]
    }
  ],
  "effectiveTimePeriod": {
    "startDate": "2027-01-15T09:00:00.000Z",
    "endDate": "2027-01-16T09:00:00.000Z"
  }
}
```

Steps:

1. Create the rule on a **test security configuration**: `POST /appsec/v1/configs/{configId}/custom-rules` with the body above, or Security Configurations > the configuration > Custom Rules > new rule with the same conditions.
2. **Do not set an action for it in any security policy, and do not activate any version.** Akamai's reference says that a rule whose action is `none` is not associated with the policy.
3. Open the rule in the console, then read it back with `GET /appsec/v1/configs/{configId}/custom-rules/{ruleId}`.
4. In the console, add a **Path** condition for `/login` to the same rule, save, and read the rule back again.
5. Delete the rule.

Questions:

1. Was the body accepted as sent? Are dates without milliseconds (`2027-01-15T09:00:00Z`) accepted too?
2. Does the console show `asNumberMatch` as an AS Number condition with 64500?
3. How does the console show the User-Agent condition: the `*` wildcards and the case flag?
4. Which options does the Path condition offer (wildcard, ignore segments, normalize, case)? Paste the `pathMatch` condition of the JSON you read back.
5. Is there a TLS fingerprint condition in the builder? What format does it ask for: JA3, JA4 or something else?

<!-- imperva -->
## Imperva Cloud WAF

Why: Imperva's syntax guides could not be read from where OAW is developed, so this is the least verified syntax of the ten. See [the Imperva page](waf/imperva.md).

```bash
python -c "from oaw.model import Rule; from oaw.waf import compile_rule; print(compile_rule(Rule.of({'asn': 64500, 'method': 'POST'}), 'imperva', name='oaw-verify').body)"
```

The JSON is for the API. For the console, only the filter:

```
ASN == 64500 & Method == POST
```

Steps:

1. Websites > a **test site** > Security > Rules > Add Rule. Name it `oaw_verify`, paste the filter into the rule editor and choose the action **Alert only**. Alert logs and never blocks.
2. Save, then open the rule again.
3. Delete the rule.

Questions:

1. Was the filter accepted as typed? Did the editor rewrite it? Paste what it saved.
2. Does the rule name take a hyphen (`oaw-verify`)?
3. In the editor's list of parameters, is there a TLS fingerprint, JA3 or JA4 entry? What is it called?
4. Does the editor's help say whether `User-Agent contains "X"` and `URL contains "X"` tell upper case from lower case?
5. If you use the API: does `POST /api/prov/v2/sites/{siteId}/rules` accept `"enabled": true` in the body?

<!-- azure_fd -->
## Azure Front Door: the path

Why: no Microsoft page says whether `RequestUri` holds the full URL or only the path, so OAW's rules for Front Door leave the path out. Two rules that only log settle it. See [the Front Door page](waf/azure_fd.md).

This one needs a request, so use a **test endpoint** with its own WAF policy. `Log` does not block and does not stop the evaluation.

These two rules are written by hand for this test. OAW does not generate them:

```json
[
  {
    "name": "OAWpathBegins", "priority": 90, "enabledState": "Enabled", "ruleType": "MatchRule", "action": "Log",
    "matchConditions": [
      {"matchVariable": "RequestUri", "operator": "BeginsWith", "negateCondition": false, "matchValue": ["/login"]}
    ]
  },
  {
    "name": "OAWpathRegex", "priority": 91, "enabledState": "Enabled", "ruleType": "MatchRule", "action": "Log",
    "matchConditions": [
      {"matchVariable": "RequestUri", "operator": "RegEx", "negateCondition": false, "matchValue": ["^https?://[^/]+/login"]}
    ]
  }
]
```

Steps:

1. Add both to `properties.customRules.rules` of the test policy (portal: Web Application Firewall policies > the policy > Custom rules), keeping the rules it already has.
2. Request `https://<test endpoint>/login?x=1` and `https://<test endpoint>/LOGIN` once each.
3. Read the WAF log (`FrontDoorWebApplicationFirewallLog`) for those two requests.
4. Remove both rules.

Questions:

1. Which rule matched `/login?x=1`: `OAWpathBegins`, `OAWpathRegex`, both or neither?
2. Did either match `/LOGIN`?
3. What does the log show as the matched value, if it shows one?
