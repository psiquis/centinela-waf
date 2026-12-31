# Akamai App & API Protector

Implemented from the vendor documentation; not tested against the product.

## What is generated

The body of a custom rule (`"operation": "AND"`, `"structured": true`, tag `oaw`): `asNumberMatch` for the network, `requestMethodMatch` for the method and `requestHeaderMatch` for the User-Agent, with `*` wildcards around the value and case-sensitive. `effectiveTimePeriod` carries the end date.

The `*` and `?` wildcards have no documented escape. OAW's User-Agent fragments cannot contain either.

## Where it goes

Security Configurations > the configuration > Custom Rules. The rule does nothing until its action is set in a security policy (`alert`) and the configuration version is activated (staging first). Console menu labels, and whether an active version has to be cloned first, are not confirmed. OAW does not call the Akamai API.

Deployment target: `security_config`, `config_id`, `security_policy`; optional `config_version`, `contract`, `account_switch_key`.

## `asn_lists`

Older versions named the network through a client list given in `waf_options.asn_lists`. That option is still accepted, so configurations keep loading, but it is ignored and the rule carries a warning. Remove it.

## What it cannot express

- The path: how `pathMatch` treats wildcards and segments is not described.
- JA4: `clientTlsFingerprintMatch` exists, but nothing says it takes JA4 and its only example is in another format.

Without JA4 some attacks cannot be told apart from visitors: in the simulator, the rotating agent and the password reset abuse give an alert without a rule.

Only the `alert` action is offered. `deny` and `deny_custom` exist in Akamai.

## Documentation

- https://techdocs.akamai.com/application-security/reference/post-config-custom-rules
- https://techdocs.akamai.com/application-security/reference/condition-values
- https://techdocs.akamai.com/application-security/reference/put-custom-rule
- https://techdocs.akamai.com/application-security/reference/post-activations
- https://techdocs.akamai.com/cloud-security/docs/set-protections
