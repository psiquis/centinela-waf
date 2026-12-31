# F5 Distributed Cloud

Implemented from the vendor documentation; not tested against the product.

**The JSON field names are not confirmed.** F5's API reference could not be read; the concepts come from the console guide. Compare every condition and the expiration date in the console before saving.

## What is generated

A service policy rule with `action`, `expiration_timestamp` and `asn_list`, `ja4_tls_fingerprint`, `headers` (User-Agent, as a regular expression with its metacharacters escaped), `http_method` and `path.prefix_values`.

- `NEXT_POLICY` (default). To observe only, tick **Log Rule Evaluation** on the rule in the console: a match is logged and evaluation goes on. The JSON does not carry that tick (its field name is unknown). Without it, matching traffic skips the rest of the policy.
- `DENY` (`waf_options.action`, needs `allow_block`). Leave Log Rule Evaluation off.

## Where it goes

Multi-Cloud App Connect > the namespace > Security > Service Policies > Service Policies > the policy > Custom Rule List. The policy applies to the HTTP load balancer directly or through the namespace's active service policies.

Deployment target: `tenant`, `namespace`, `load_balancer`, `service_policy`.

**Never apply a policy that holds only this rule.** A request that no policy rule matches is denied. Add the rule to the existing policy, after its blocking rules and before the one that allows the rest.

## What has to be kept in mind

- The expiration date is native: after it the rule stays visible and is not applied.
- That the header regular expression is case-sensitive is an inference; how it is anchored is not documented.
- Licence or add-on requirements were not found either way.

## What it cannot express

All five conditions are expressed. `ALLOW` is deliberately not offered.

## Documentation

- https://docs.f5.com/distributed-cloud/how-to/app-security/service-policy/
- https://docs.f5.com/distributed-cloud/reference/access-logs-ref/
