# Imperva Cloud WAF

Implemented from the vendor documentation; not tested against the product. Of the ten, this is the one with the least verified syntax: [help us check it](../verify-a-waf.md#imperva-cloud-waf).

## What is generated

The JSON body of a custom rule of a site: `name`, `action`, `filter`, `enabled`. The `filter` text alone is what goes into the console's rule editor. It carries the network and the method, and nothing else:

```
ASN == 64500 & Method == POST
```

Actions: `RULE_ACTION_ALERT` (default), `RULE_ACTION_CAPTCHA`, `RULE_ACTION_BLOCK`. `BLOCK_IP` and `BLOCK_USER` are not offered: they punish more than the matched request.

## Where it goes

A site's rules (Websites > the site > Rules; the menu names are not verified). By API: `POST https://my.imperva.com/api/prov/v2/sites/{siteId}/rules`. OAW does not call it.

## What it cannot express, and why

- User-Agent and path. Imperva's filters can match on more than this (its Terraform examples use `Full-URL`), and OAW leaves both out on purpose. The engine tests a rule against your history telling upper case from lower case, and whether Imperva's `contains` does the same could not be confirmed. If it does not, the deployed rule would match more than the tested one. They stay out until somebody has checked it in the product.
- JA4 or any TLS fingerprint: the API specification read has no such filter parameter. A rule with JA4 is not proposed.
- Expiry: the v2 schema has none for security rules.

With the network and the method alone, few rules pass the replay: most alerts for this WAF come without a rule.

## What is not verified

Imperva's prose guides (rule syntax, rule parameters, creating a rule) now redirect to docs-cybersec.thalesgroup.com, which serves its text only to a browser: they were not read. So, not verified:

- That the editor accepts the filter as written. `ASN`, `Method`, `==` and `&` come from Imperva's API specifications, Terraform provider and CLI, and from its community forum, not from the syntax guide.
- `enabled`. The `Rule` definition of the v2 specification does not list it. Imperva's Terraform provider sends it to that same endpoint and documents it as optional, default true. If the API rejects it, remove it: the default is the same.
- The characters a rule name takes (OAW writes `oaw_<alert>`, without a hyphen), and whether the 400-character limit of the v1 API applies to v2.
- Case sensitivity of parameter values. Methods other than GET, POST, PUT and HEAD.
- Plan or add-on, API permissions, rate limit, maximum number of rules, propagation time and evaluation order.

## Sources

- https://github.com/imperva/imperva-web-api-composer/blob/master/src/assets/cwaf/json/cloud-waf-api-v2.json (endpoint, `name`, `action`, `filter`, the action list. No `enabled`, no fingerprint parameter)
- https://github.com/imperva/terraform-provider-incapsula/blob/master/website/docs/r/incap_rule.html.markdown (`enabled`: "Default value is true")
- https://github.com/imperva/terraform-provider-incapsula/blob/master/incapsula/client_incap_rule.go (the provider sends `enabled` to `/sites/{id}/rules` of the v2 API)
- https://github.com/imperva/imperva-web-api-composer/blob/master/src/assets/cwaf/cwaf-v1-swagger-3.json
- https://github.com/imperva/incapsula-cli/blob/master/README.md
- https://community-cybersec.thalesgroup.com/discussion/flexing-with-incaprules-1
- Not read (browser only): https://docs.imperva.com/bundle/cloud-application-security/page/rules/rule-parameters.htm

Checked on 31 Dec 2026.
