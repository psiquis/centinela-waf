# Azure Front Door

Implemented from the vendor documentation; not tested against the product.

## What is generated

One element of `properties.customRules` of a Front Door WAF policy (`ruleType` `MatchRule`): JA4 (`ClientFingerprint`), ASN (`AsnMatch`), User-Agent (`RequestHeader` `Contains`) and method (`RequestMethod` `Equal`). The name keeps letters and digits only.

- Actions (`waf_options.action`): `Log` (default), `CAPTCHA`, `JSChallenge`, `Block`.
- `waf_options.ip_source`: `RemoteAddr` (default, follows `X-Forwarded-For`) or `SocketAddr` (the connecting address). Used by the ASN condition only. The history uses the client address, so with another proxy in front `SocketAddr` is not what was replayed.
- `waf_options.priority`: 100 by default, 1 to 1,000,000. These bounds are OAW's; Microsoft documents none.

## Where it goes

Azure portal > Web Application Firewall policies > the policy > Custom rules. The JSON is for the API (`2026-04-01` or later for ASN and JA4) or a template; a `PUT` writes the whole policy, so read it first. The documented `az network front-door waf-policy` commands offer neither `AsnMatch`, `ClientFingerprint`, `JSChallenge` nor `CAPTCHA`.

## What has to be kept in mind

- ASN and JA4 need Front Door Premium.
- In 2026 some subscriptions needed Microsoft to enable JA4; whether this is still so is not confirmed.
- Actions other than `Log` apply only with the policy in Prevention mode.
- A rule with a lower priority number that allows or blocks ends the evaluation first. The policy has to be associated with the domain or route.
- Whether `Contains` is case-sensitive is not documented. Nor is the tier that CAPTCHA needs.
- The JavaScript challenge needs Premium, has no AJAX or API support and blocks a first request with a body over 64 KB.
- There is no expiry: remove the rule by hand.

## What it cannot express

The path. `RequestUri` holds the full URI (scheme, host, path, query), so `BeginsWith "/login"` would never match. A `RegEx` anchored on the authority could express it, but no official product page says what the engine compares, so it is left out until somebody has tried it.

## Documentation

- https://learn.microsoft.com/en-us/azure/web-application-firewall/afds/waf-front-door-custom-rules
- https://learn.microsoft.com/en-us/azure/web-application-firewall/afds/asn-match-condition
- https://learn.microsoft.com/en-us/azure/web-application-firewall/afds/client-fingerprint-match-condition
- https://learn.microsoft.com/en-us/azure/templates/microsoft.network/frontdoorwebapplicationfirewallpolicies
- https://learn.microsoft.com/en-us/azure/web-application-firewall/afds/waf-front-door-policy-settings
- https://learn.microsoft.com/en-us/azure/web-application-firewall/waf-javascript-challenge
