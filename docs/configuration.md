# Configuration reference: WAFs, rule creation, deployment targets and log sources

What each WAF and each log source needs, and the switches that let Open Autonomous WAF (OAW) create a rule. The examples are [`examples/oaw.toml`](../examples/oaw.toml) (local mode) and [`examples/soc.toml`](../examples/soc.toml) (server). The models are in [models.md](models.md).

## WAFs: what OAW does with each

Ten WAFs, in `src/oaw/waf/`. The table is what the code declares: the conditions a rule can carry, and the action it proposes by default, which is always the one visitors do not notice. Each has its own page with what is generated, where it goes and what is not verified.

| WAF | `waf =` | Conditions the rule can use | Default action | Created by OAW |
| --- | --- | --- | --- | --- |
| [Cloudflare](waf/cloudflare.md) | `cloudflare` | JA4, ASN, User-Agent, method, path | `log` | Yes, if enabled |
| [AWS WAF](waf/aws.md) | `aws` | JA4, ASN, User-Agent, method, path | `Count` | No |
| [Azure Front Door](waf/azure_fd.md) | `azure_fd` | JA4, ASN, User-Agent, method | `Log` | No |
| [Akamai](waf/akamai.md) | `akamai` | ASN, User-Agent, method | `alert`, with expiry | No |
| [F5 Distributed Cloud](waf/f5_xc.md) | `f5_xc` | JA4, ASN, User-Agent, method, path | `NEXT_POLICY` with `log_rule_evaluation`, and expiry | No |
| [Imperva Cloud WAF](waf/imperva.md) | `imperva` | ASN, method | `RULE_ACTION_ALERT` | No |
| [Fastly Next-Gen WAF](waf/fastly.md) | `fastly` | User-Agent, method, path | `add_signal` | No |
| [Google Cloud Armor](waf/gcp_armor.md) | `gcp_armor` | JA4, ASN, User-Agent, method, path (JA4 on global backend policies only) | `preview` | No |
| [Azure Application Gateway WAF v2](waf/azure_appgw.md) | `azure_appgw` | User-Agent, method, path | `Log` | No |
| [F5 BIG-IP (iRule)](waf/f5_bigip.md) | `f5_bigip` | User-Agent, method, path | `log` | No |

Only Cloudflare has been tried against the real product. The other nine are implemented from the vendors' documentation and their rules have not been pasted into the product by us. [Ten minutes with a test policy](verify-a-waf.md) settle it for one of them: [tell us if yours is accepted](https://github.com/psiquis/open-autonomous-waf/issues/new?template=waf_verification.yml).

A WAF without ASN and JA4 (Fastly, Application Gateway, BIG-IP) often gets an alert without a rule: with User-Agent, method and path alone, few rules pass the replay against the history.

If your logs lack one of the pieces, remove it with `conditions = ["asn", "ua", "method", "path"]` in the service. The engine will look for the rule without it, instead of trimming one already replayed.

## Creating the rule in Cloudflare

Cloudflare is the only WAF OAW can write to. It is off by default, for the server and for each service. All three are needed, besides a person pressing the button and confirming:

- `allow_apply = true` in `[cloudflare]`.
- `allow_apply = true` in the service.
- A token with `Zone > Zone WAF > Edit`. On a server it has to be the token of a Cloudflare connection of that client, and the domain has to be visible with it.

The default action is `log`, which affects nobody, but Cloudflare only accepts it in Enterprise zones. In the others the rule is generated to be copied, and OAW only creates it if the service chooses `waf_options = { action = "managed_challenge" }` and also `allow_visitor_impact = true`. The `block` action also requires `allow_block = true`.

What relaxes a safeguard is not set from the local panel or the SOC console. In local mode those keys go in the service, in `oaw.toml`. On a server they go in the server configuration file and nowhere else:

```toml
[permissions."acme/shop"]          # or "acme/*"
allow_visitor_impact = true
allow_block = true
dual_approval = false
```

OAW withdraws the rule it created when it expires (24 hours, set with `expiry_hours`) or when the alert is closed. The server has to be running for that. Rules you copy by hand you have to remove yourself.

Against the real Cloudflare API this has been tried once: a `managed_challenge` rule on one zone, withdrawn seconds later. See [What is tested](testing-and-limits.md#what-is-tested-and-what-is-not).

## Deploy to: where each rule goes

Each service can record where its rules have to be applied. Every proposal carries it (SOC console, local panel, `oaw show`, Teams, Slack, webhook and the CSV report), together with the client, the domain, the vendor console path to follow (general guidance: menus change between versions), the initial action and its effect, and when to remove the rule.

| WAF | Fields of the deployment target (`target`) |
| --- | --- |
| Cloudflare | Zone name and, optionally, account. The zone id is the `zone` of the service, and the phase is always `http_request_firewall_custom` |
| AWS WAF | Account id, web ACL name, scope (`REGIONAL` or `CLOUDFRONT`), region and, optionally, the web ACL ARN |
| Azure Front Door | Subscription, resource group, WAF policy |
| Akamai | Security configuration, configuration id, security policy id and, optionally, configuration version, contract id and account switch key |
| F5 Distributed Cloud | Tenant, namespace, HTTP load balancer, service policy |
| Imperva Cloud WAF | Site id and, optionally, account id and site name |
| Fastly Next-Gen WAF | Workspace id |
| Google Cloud Armor | Project id, security policy name, scope (`global` or `regional`) and, optionally, region and backend service |
| Azure Application Gateway WAF v2 | Subscription, resource group, WAF policy and, optionally, the application gateway |
| F5 BIG-IP | Partition, virtual server and, optionally, device or cluster |

```toml
[services.blog.target]
web_acl = "blog-acl"
scope = "REGIONAL"
region = "eu-west-1"
```

The key of each field is in the `target` of its module in `src/oaw/waf/`, and the SOC console shows them as a form. Apart from those marked optional, the fields have to be filled in before a rule of that service can be approved (on a server). What is filled in is checked for its format, not against the product.

## Before applying a rule

Each rule comes with its own warnings, and each [WAF page](waf/) lists what the product cannot express and what is not verified. The ones that surprise most often:

| WAF | Bear in mind |
| --- | --- |
| Cloudflare | `log` is Enterprise only: without that plan choose `managed_challenge`. JA4 needs Bot Management on Enterprise |
| AWS WAF | The AWS WAF log does not carry the response of the origin. Use the CloudFront or load balancer access logs |
| Azure Front Door | It does not use the path. ASN, JA4 and CAPTCHA need Front Door Premium |
| Akamai | It does not use the path or JA4. The rule does nothing until its action is set in the policy and the version is activated |
| F5 Distributed Cloud | `NEXT_POLICY` goes with Log Rule Evaluation, which only observes. If the saved rule does not show it ticked, the matching traffic skips the rest of that policy. Test it in pre-production first |
| Imperva Cloud WAF | Network and method only, so few rules pass the replay. Its filter syntax is the least verified of the ten |
| Google Cloud Armor | JA4 only on a global backend policy: Google documents JA3 only for regional ones |
| Fastly | Request rules have no log-only action: `add_signal` tags the requests, and the signal has to exist first |

## Log sources

A service reads its traffic from a SIEM, from the API of its own WAF where that API gives all the traffic, or, in local mode only, from a file of JSON lines. A SIEM works with every WAF.

| Source | `type =` | What is asked when registering it | Tested against |
| --- | --- | --- | --- |
| Cloudflare analytics | `cloudflare` | API token. Only usable if the WAF is Cloudflare | One real domain. The data is sampled |
| Splunk | `splunk` | Address, token and query | A server that imitates its API |
| Cortex XSIAM | `xsiam` | Address, key identifier and API key, query | A server that imitates its API |
| OpenSearch, Wazuh, Elasticsearch | `opensearch` | Address, user and password or key, index | A real OpenSearch in continuous integration. Wazuh and Elasticsearch, no |
| AWS CloudWatch Logs (AWS WAF) | `aws_logs` | Region, access key, log group, host | A server that imitates its API |
| Azure Log Analytics (Front Door, Application Gateway) | `azure_logs` | Tenant, client and workspace ids, client secret, host | A server that imitates its API |
| F5 Distributed Cloud API | `f5_xc` | Console address, API token, namespace | A server that imitates its API |
| File of JSON lines | `file` | Path. Local mode only | Automated tests and `oaw demo` |

The three vendor APIs at the bottom are experimental and have never been run against the real service. Setup, permissions, cost and what each one lacks are in [log-sources.md](log-sources.md). AWS bills each Logs Insights query by the data it scans, and Azure bills ingestion per GB.

## Settings of the engine

The keys of a service and their defaults are in [`examples/oaw.toml`](../examples/oaw.toml): `window_minutes` (10), `delay_minutes`, `baseline_days` (7), `paths`, `sensitive_paths`, `ua_tokens`, `exceptions`, `known_actors`, `max_events` (500,000, at most 1,000,000). The thresholds of the detection (`volume_factor`, `min_volume_excess`, `min_weekday_days` and others) go in `[services.<name>.thresholds]`. Those of the collateral and of what is said besides the rule are `holdout_days` (1; 0 turns it off), `max_novelty` (0.01; 1 turns it off), `cluster_cap` (1: no correction), `min_observed` (5, sampled sources) and `few_clients` (5): see [how it decides](how-it-works.md). If you change one, measure before and after with `oaw evaluate` and `oaw evaluate --realistic`.

On a server, the settings of the server itself (`retention_days`, `idle_minutes`, `workers`, `[network]`, `[audit]`, `[permissions]`) are in [`examples/soc.toml`](../examples/soc.toml) and in the [operations guide](soc.md).
