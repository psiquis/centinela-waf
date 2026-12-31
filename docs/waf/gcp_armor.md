# Google Cloud Armor

Implemented from the vendor documentation; not tested against the product.

## What is generated

The JSON body of `securityPolicies.addRule`: `priority` (900 unless the service sets another), `description` (at most 64 characters), a CEL expression, `action` and `preview`.

```
origin.asn == 64500 && has(request.headers['user-agent']) && request.headers['user-agent'].contains('python-requests/') && request.method == 'POST' && request.path.startsWith('/login')
```

`has()` guards the header, as the reference recommends, while the limit of five subexpressions leaves room for it.

Actions: `preview` (default: `deny(403)` with `preview: true`, nothing enforced), `challenge` (redirect to reCAPTCHA; global backend policies only), `block` (`deny(403)`).

## Where it goes

A backend security policy (type CLOUD_ARMOR) attached to a backend service: Cloud Armor policies > the policy > Rules > Add rule > Advanced mode. By API: `POST .../global/securityPolicies/{policy}/addRule`, or the `regions/{region}` form for a regional policy. OAW does not call it.

## What it cannot express, and why

The five conditions are expressed on a global backend policy. There is no log action (preview takes its place) and no expiry field, so the rule has to be removed by hand.

- **JA4 on a regional policy.** Google's overview gives "JA3 only" for regional external and regional internal Application Load Balancers. With `scope = "regional"` in the deployment target, a rule with JA4 still goes out, in preview, with a warning that it may be rejected or never match. For a service behind a regional policy, leave `ja4` out of its `conditions`.
- `origin.tls_ja4_fingerprint` is an empty string when there is no fingerprint (plain HTTP): the rule then does not match, and it is not an error.
- Edge and network edge policies are not targeted: edge policies have no fingerprint attribute, network edge policies do not use expressions.

## What is not verified

Behaviour of a missing User-Agent header without `has()`; case sensitivity (inferred from the examples); that `request.path` excludes the query string; escaping inside quoted strings (the reference does not document it; OAW uses backslash escapes); whether a regional policy rejects a JA4 expression or only never matches it; whether any condition needs Cloud Armor Enterprise; propagation time; the parent menu of the console path.

## Sources

- https://docs.cloud.google.com/armor/docs/rules-language-reference
- https://docs.cloud.google.com/armor/docs/create-security-policy-rules
- https://docs.cloud.google.com/armor/docs/security-policy-overview (what each kind of policy supports: regional, "JA3 only")
- https://docs.cloud.google.com/armor/quotas
- https://docs.cloud.google.com/armor/docs/best-practices
- https://docs.cloud.google.com/armor/docs/request-logging
- https://docs.cloud.google.com/armor/docs/bot-management
- https://docs.cloud.google.com/compute/docs/reference/rest/v1/securityPolicies
- https://docs.cloud.google.com/compute/docs/reference/rest/v1/securityPolicies/addRule
- https://docs.cloud.google.com/sdk/gcloud/reference/compute/security-policies/rules/create
- https://docs.cloud.google.com/resource-manager/docs/creating-managing-projects

Checked on 31 Dec 2026.
