# F5 Distributed Cloud

Implemented from the vendor documentation; not tested against the product. The default of this WAF is the one where a wrong guess costs most: [help us check it](../verify-a-waf.md#f5-distributed-cloud).

## What is generated

One rule of a service policy's custom rule list, as JSON: `metadata.name` and a `spec` with `action`, `expiration_timestamp`, `waf_action.none` and one choice each of client (`any_client`), address (`any_ip`) and network (`asn_list.as_numbers`, or `any_asn`). The conditions are `ja4_tls_fingerprint.exact_values`, `headers` (User-Agent, as a regular expression with its metacharacters escaped), `http_method.methods` and `path.prefix_values`.

- `NEXT_POLICY` (default) goes with `"log_rule_evaluation": true`. F5's guide describes Log Rule Evaluation as an observation mode: the match is logged, the action is not enforced and the next rules still run. **Check that the saved rule shows Log Rule Evaluation ticked.** Without it, Next Policy makes matching traffic leave this policy, later DENY rules included.
- `DENY` (`waf_options.action`, needs `allow_block`) carries no `log_rule_evaluation`. Leave Log Rule Evaluation off.

## Where it goes

Multi-Cloud App Connect > the namespace > Security > Service Policies > Service Policies > the policy > Custom Rule List. The policy applies to the HTTP load balancer directly or through the namespace's active service policies.

Deployment target: `tenant`, `namespace`, `load_balancer`, `service_policy`.

**Never apply a policy that holds only this rule.** A request that no policy rule matches is denied. Add the rule to the existing policy, after its blocking rules and before the one that allows the rest.

## What has to be kept in mind

- The expiration date is native: after it the rule stays visible and is not applied.
- Licence or add-on requirements were not found either way.

## What it cannot express

All five conditions are expressed. `ALLOW` is deliberately not offered.

## What is not verified

Field names come from F5's API reference and from its Terraform provider. Most are in the API reference. These rest on a single source each, or on none:

| Item | Where it is | Where it is not |
| --- | --- | --- |
| `log_rule_evaluation` | Terraform provider ("continue to evaluate rules in the sequence") | The API reference page |
| `ja4_tls_fingerprint` | API reference; the console guide offers JA4 or JA3 | The Terraform provider, which has only the JA3 `tls_fingerprint_matcher` |
| The text `NEXT_POLICY` | The console calls the action Next Policy | The API reference shows only `DENY`; the provider gives no list of values |
| `challenge_action` | The Terraform provider marks it as required | The API reference. No page read gives its values, so OAW does not write it. If F5 asks for it, tell us what it offered |

Also not verified: that the console's JSON view takes the rule as written; that Log Rule Evaluation means the same with Next Policy as the guide says for Allow and Deny; how the header regular expression is anchored and whether it tells upper case from lower case (`.*text.*` is safe under a full or a partial match).

## Sources

- https://docs.cloud.f5.com/docs-v2/api/service-policy (API reference: field names of `spec`)
- https://github.com/volterraedge/terraform-provider-volterra/blob/main/docs/resources/volterra_service_policy.md (`rule_list.rules.spec`, `log_rule_evaluation`, `challenge_action`)
- https://docs.f5.com/distributed-cloud/how-to/app-security/service-policy/ (console path, actions, Log Rule Evaluation, expiry, what happens to unmatched requests)
- https://docs.f5.com/distributed-cloud/reference/access-logs-ref/

Checked on 31 Dec 2026.
