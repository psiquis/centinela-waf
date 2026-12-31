# Azure Application Gateway WAF v2

Implemented from the vendor documentation; not tested against the product.

## What is generated

One element of `properties.customRules` of a WAF policy: a `MatchRule` with `priority` (50 unless the service sets another, 1 to 100) and the conditions joined with AND. The property `negationConditon` is spelled as in the ARM schema.

Actions: `Log` (default), `JSChallenge` (preview), `Block`. In a policy in Detection mode custom rules only log, whatever their action. `CAPTCHA` is in the schema but its status on Application Gateway is not documented: not offered.

## Where it goes

Web Application Firewall policies > the policy > Custom rules > Add custom rule. There is no per-rule REST endpoint: by API, read the policy, add the rule and write the whole policy back. OAW does not call it.

## What it cannot express, and why

- ASN and JA4 (or JA3): no operator or variable for them. Rules that use them are not proposed.
- Methods TRACE and CONNECT: not among the documented values.
- Expiry: the custom rule schema has none.

Without ASN and JA4 the engine often finds no safe rule for this WAF: the alert is raised without one.

## What is not verified

What `RequestUri` contains in a custom rule (the path condition should be checked in the log before blocking); case sensitivity (no transform is added); the characters allowed in policy and rule names; propagation time.

## Sources

- https://learn.microsoft.com/en-us/azure/web-application-firewall/ag/custom-waf-rules-overview
- https://learn.microsoft.com/en-us/azure/templates/microsoft.network/applicationgatewaywebapplicationfirewallpolicies
- https://learn.microsoft.com/en-us/rest/api/application-gateway/web-application-firewall-policies/create-or-update
- https://learn.microsoft.com/en-us/azure/web-application-firewall/ag/policy-overview
- https://learn.microsoft.com/en-us/azure/web-application-firewall/ag/create-waf-policy-ag
- https://learn.microsoft.com/en-us/azure/web-application-firewall/waf-javascript-challenge
- https://learn.microsoft.com/en-us/azure/azure-resource-manager/management/resource-name-rules
- https://github.com/MicrosoftDocs/azure-docs/blob/main/includes/application-gateway-limits.md
