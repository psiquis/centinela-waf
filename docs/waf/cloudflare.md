# Cloudflare

A WAF custom rule in the Rules language. It is the only WAF in which OAW can create the rule itself.

## What is generated

An expression with one clause per condition, joined with `and`. Inside quoted strings `\` and `"` are escaped.

```
(cf.bot_management.ja4 eq "t13d..." and ip.src.asnum eq 64500 and http.user_agent contains "python-requests/" and http.request.method eq "POST" and starts_with(http.request.uri.path, "/login"))
```

Actions, set with `waf_options.action`: `log` (default, Enterprise only), `managed_challenge`, `block`.

## Where it goes

The zone, Security > Security rules > Create rule > Custom rules. By API it is the entry point ruleset of the phase `http_request_firewall_custom`; a new rule is appended at the end.

## What has to be kept in mind

- Custom rules per zone: Free 5, Pro 20, Business 100, Enterprise 1,000. An earlier Block or Skip rule can stop a request before it reaches the new one.
- A challenge cannot be solved by AJAX or fetch requests or API clients: for them it is a block.
- JA4 needs Enterprise with Bot Management. It can be empty: plain HTTP, resumed TLS sessions, requests that a Worker sends to another zone, and requests for which Bot Management is skipped. The rule then does not match.
- Cloudflare may normalise the path before comparing it, so it can differ from the logged one.
- The rule object has no expiry date. OAW withdraws the rules it created; the others are removed by hand.

## What it does not express or offer

All five conditions are expressed. `js_challenge`, `challenge`, `skip` and JA3 exist in Cloudflare and are not offered.

## What has been exercised against the product

- Reading analytics from a real zone.
- One create and withdraw of a `managed_challenge` custom rule on one zone on 31 Dec 2026.

Not exercised: the rule matching traffic, withdrawal on expiry, the `log` and `block` actions, and JA4 in a rule. The rest comes from the documentation.

## Sources

- https://developers.cloudflare.com/bots/additional-configurations/ja3-ja4-fingerprint/ (when JA4 is absent)
- https://developers.cloudflare.com/ruleset-engine/rules-language/fields/reference/cf.bot_management.ja4/
- https://developers.cloudflare.com/waf/custom-rules/
- https://developers.cloudflare.com/waf/custom-rules/create-dashboard/
- https://developers.cloudflare.com/ruleset-engine/rules-language/actions/
- https://developers.cloudflare.com/ruleset-engine/rules-language/values/
- https://developers.cloudflare.com/ruleset-engine/rulesets-api/add-rule/
- https://developers.cloudflare.com/cloudflare-challenges/challenge-types/challenge-pages/
