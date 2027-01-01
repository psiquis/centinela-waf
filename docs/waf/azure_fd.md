# Azure Front Door

Implemented from the vendor documentation; not tested against the product. One test would settle the path: [help us check it](../verify-a-waf.md#azure-front-door-the-path).

## What is generated

One element of `properties.customRules.rules` of a Front Door WAF policy (`ruleType` `MatchRule`): JA4 (`ClientFingerprint`), ASN (`AsnMatch`), User-Agent (`RequestHeader` `Contains`) and method (`RequestMethod` `Equal`). The name keeps letters and digits only.

- Actions (`waf_options.action`): `Log` (default), `CAPTCHA`, `JSChallenge`, `Block`.
- `waf_options.ip_source`: `RemoteAddr` (default, follows `X-Forwarded-For`) or `SocketAddr` (the connecting address). Used by the ASN condition only. The history uses the client address, so with another proxy in front `SocketAddr` is not what was replayed.
- `waf_options.priority`: 100 by default, 1 to 1,000,000. These bounds are OAW's; Microsoft documents none.

## Where it goes

Azure portal > Web Application Firewall policies > the policy > Custom rules. The JSON is for the API or a template; a `PUT` writes the whole policy, so read it first. The documented `az network front-door waf-policy` commands offer neither `AsnMatch`, `ClientFingerprint`, `JSChallenge` nor `CAPTCHA`.

## What has to be kept in mind

- ASN, JA4, CAPTCHA and the JavaScript challenge need Front Door Premium.
- Actions other than `Log` apply only with the policy in Prevention mode.
- A rule with a lower priority number that allows or blocks ends the evaluation first. The policy has to be associated with the domain or route.
- CAPTCHA and the JavaScript challenge have no AJAX or API support, and both block a first request with a body over 64 KB. CAPTCHA is meant for HTML pages.
- There is no expiry: remove the rule by hand.

## What it cannot express

The path. Microsoft's pages do not say what `RequestUri` holds in a custom rule: the full URL or only the path. So neither `BeginsWith "/login"` nor a `RegEx` anchored on the host can be claimed to mean what was tested, and the path is left out until somebody has tried it.

## What is not verified

- Which API versions accept `AsnMatch` and `JA4`. The published definition of `2026-04-01` lists `JA4`, `AsnMatch` and `ClientFingerprint`; that of `2025-03-01` lists none of them, so use `2026-04-01` or later. Nobody has sent the rule to the API.
- Whether `Contains` tells upper case from lower case: the custom rules page lists `Lowercase` and `Uppercase` transforms and states neither.
- Earlier versions of this page said that some subscriptions needed Microsoft to enable JA4. The current fingerprint page has no such note (only grouping rate limits by JA4 is in preview). If a JA4 rule never matches, look in the WAF log first.
- When Front Door has no JA4 for a request: the page does not say.

## Sources

- https://learn.microsoft.com/en-us/azure/web-application-firewall/afds/waf-front-door-custom-rules
- https://learn.microsoft.com/en-us/azure/web-application-firewall/afds/asn-match-condition ("Applies to: Front Door Premium")
- https://learn.microsoft.com/en-us/azure/web-application-firewall/afds/client-fingerprint-match-condition
- https://learn.microsoft.com/en-us/azure/web-application-firewall/afds/captcha-challenge (Premium, no AJAX or API, 64 KB)
- https://learn.microsoft.com/en-us/azure/web-application-firewall/waf-javascript-challenge
- https://learn.microsoft.com/en-us/azure/templates/microsoft.network/frontdoorwebapplicationfirewallpolicies
- https://learn.microsoft.com/en-us/azure/web-application-firewall/afds/waf-front-door-policy-settings

Checked on 31 Dec 2026.
