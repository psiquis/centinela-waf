# Imperva Cloud WAF

Implemented from the vendor documentation; not tested against the product.

## What is generated

The JSON body of a custom rule of a site: `name`, `action`, `filter`, `enabled`. The `filter` text alone is what goes into the console's rule editor.

```
ASN == 64500 & User-Agent contains "python-requests/" & Method == POST & URL contains "^/login"
```

Actions: `RULE_ACTION_ALERT` (default), `RULE_ACTION_CAPTCHA`, `RULE_ACTION_BLOCK`. `BLOCK_IP` and `BLOCK_USER` are not offered: they punish more than the matched request.

## Where it goes

A site's rules (Websites > the site > Rules; the menu names are not verified). By API: `POST https://my.imperva.com/api/prov/v2/sites/{siteId}/rules`. OAW does not call it.

## What it cannot express, and why

- JA4 or any TLS fingerprint: no such filter parameter was found in the official sources. A rule with JA4 is not proposed.
- Expiry: the v2 schema has none for security rules.

## What is not verified

Imperva's prose guides (rule syntax, rule parameters, creating a rule) could not be read. The syntax comes from Imperva's API specifications, Terraform provider and CLI, and, for `&` and "starts with", from its community forum. Not verified: that the editor accepts the text as written; that the 400-character limit of the v1 API applies to v2; case sensitivity; whether `URL` excludes the query string; whether the text after `^` is read as a regular expression; escaping of quotes and backslashes; methods other than GET, POST, PUT and HEAD; plan or add-on; API permissions, rate limit, maximum number of rules, propagation time and evaluation order.

## Sources

- https://github.com/imperva/imperva-web-api-composer/blob/master/src/assets/cwaf/json/cloud-waf-api-v2.json
- https://github.com/imperva/imperva-web-api-composer/blob/master/src/assets/cwaf/cwaf-v1-swagger-3.json
- https://github.com/imperva/terraform-provider-incapsula/blob/master/website/docs/r/incap_rule.html.markdown
- https://github.com/imperva/terraform-provider-incapsula/blob/master/incapsula/client_incap_rule.go
- https://github.com/imperva/terraform-provider-incapsula/blob/master/website/docs/r/waiting_room.html.markdown
- https://github.com/imperva/incapsula-cli/blob/master/README.md
- https://community-cybersec.thalesgroup.com/discussion/imperva-security-rule-url-starts-with
- https://community-cybersec.thalesgroup.com/discussion/flexing-with-incaprules-1
