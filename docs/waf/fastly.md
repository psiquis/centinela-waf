# Fastly Next-Gen WAF

Implemented from the vendor documentation; not tested against the product.

## What is generated

The JSON body of a request rule for the Fastly API (`/ngwaf/v1`), with `enabled: true` and `expires_at` set to the end date of the rule. `<WORKSPACE_ID>` has to be replaced with the workspace's ID. The legacy Signal Sciences console and API are not generated.

Actions: `add_signal` (default), `browser_challenge`, `block`. Request rules have no log-only action: `add_signal` tags matching requests with `site.oaw-<alert>`, and that signal has to be created first (`POST /ngwaf/v1/workspaces/{workspace_id}/signals` with its name).

## Where it goes

Security > Next-Gen WAF > Rules, choose the workspace, Add workspace rule. By API: `POST https://api.fastly.com/ngwaf/v1/workspaces/{workspace_id}/rules`. OAW does not call it.

## What it cannot express, and why

- ASN: there is no ASN field in rule conditions.
- JA4: the Fastly API documents only a JA3 fingerprint, and OAW's rules carry JA4.
- Methods OPTIONS and CONNECT: not among the documented values.

Without ASN and JA4 the engine often finds no safe rule for this WAF: the alert is raised without one.

## What is not verified

The `user_agent` field identifier (from Fastly's agent toolkit); whether `*` in `like` spans `/`; whether `path` excludes the query string; the effect of the workspace's log mode on challenges; the role and token scope needed; propagation time. The `{` and `}` characters are escaped in `like` along with `* ? [ ]`; the guide names only the last four (no OAW path contains any of them).

## Sources

- https://www.fastly.com/documentation/guides/next-gen-waf/rules/defining-rule-conditions/
- https://www.fastly.com/documentation/guides/next-gen-waf/rules/working-with-request-rules/
- https://www.fastly.com/documentation/guides/next-gen-waf/rules/about-rules/
- https://www.fastly.com/documentation/reference/api/ngwaf/rules/
- https://github.com/fastly/go-fastly/blob/main/fastly/ngwaf/v1/rules/api_create.go
- https://github.com/fastly/go-fastly/blob/main/fastly/ngwaf/v1/signals/api_create.go
- https://github.com/fastly/terraform-provider-fastly/blob/main/docs/resources/ngwaf_workspace_rule.md
- https://github.com/fastly/terraform-provider-fastly/blob/main/fastly/resource_fastly_ngwaf_workspace_rule_test.go
- https://github.com/fastly/fastly-agent-toolkit/blob/main/skills/fastly/references/ngwaf.md
- https://www.fastly.com/documentation/guides/next-gen-waf/about-the-agent-mode/
