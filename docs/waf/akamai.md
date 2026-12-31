# Akamai App & API Protector

Implemented from the vendor documentation; not tested against the product. One test in staging would also settle the path: [help us check it](../verify-a-waf.md#akamai-app--api-protector).

## What is generated

The body of a custom rule (`"operation": "AND"`, `"structured": true`, tag `oaw`): `asNumberMatch` for the network, `requestMethodMatch` for the method and `requestHeaderMatch` for the User-Agent, with `*` wildcards around the value and case-sensitive.

`effectiveTimePeriod` carries the start and the end date with milliseconds (`2027-01-02T00:00:00.000Z`), the form of every example in Akamai's reference. Akamai says that rules are active for 30 days by default: OAW always sends the period, with the end date of the proposal.

The `*` and `?` wildcards have no documented escape. OAW's User-Agent fragments cannot contain either.

## Where it goes

Security Configurations > the configuration > Custom Rules. The rule does nothing until its action is set in a security policy (`alert`) and the configuration version is activated (staging first). Console menu labels, and whether an active version has to be cloned first, are not confirmed. OAW does not call the Akamai API.

Deployment target: `security_config`, `config_id`, `security_policy`; optional `config_version`, `contract`, `account_switch_key`.

## What has to be kept in mind

- `asNumberMatch` has an optional `useXForwardForHeaders`, which OAW does not set. Behind another CDN or proxy, decide whether the rule needs it: the history uses the client address.
- The rule body has no action: it is set per security policy, and with the action `none` the rule is not associated with the policy.

## `asn_lists`

Older versions named the network through a client list given in `waf_options.asn_lists`. That option is still accepted, so configurations keep loading, but it is ignored and the rule carries a warning. Remove it.

## What it cannot express

- The path: `pathMatch` exists, with `valueIgnoreSegment` and `valueNormalize`, but no page says whether its values are exact, prefixes or wildcards.
- JA4: `clientTlsFingerprintMatch` exists, but nothing says it takes JA4 and its only example (16 hexadecimal characters) is in another format.

Without JA4 some attacks cannot be told apart from visitors: in the simulator, the rotating agent and the password reset abuse give an alert without a rule.

Only the `alert` action is offered. `deny` and `deny_custom` exist in Akamai.

## What is not verified

That the API takes the rule as written; what `*` and `?` mean exactly in a header value of a custom rule (the reference only says that `valueWildcard` turns them into wildcards); whether dates without milliseconds are accepted too; the console labels.

## Sources

- https://techdocs.akamai.com/application-security/reference/post-config-custom-rules (required members, condition types, `effectiveTimePeriod`, the example)
- https://github.com/akamai/akamai-apis/blob/main/apis/appsec/v1/openapi.json (the same schema as one file: "By default, rules are active for 30 days")
- https://techdocs.akamai.com/application-security/reference/condition-type-values
- https://techdocs.akamai.com/application-security/reference/put-custom-rule (the action: `alert`, `deny`, `deny_custom_{id}`, `none`)
- https://techdocs.akamai.com/application-security/reference/post-activations
- https://techdocs.akamai.com/cloud-security/docs/set-protections

Checked on 31 Dec 2026.
