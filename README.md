<p align="center"><img src="docs/img/banner.png" alt="Open Autonomous WAF: WAF rules from your own logs" width="100%"></p>

# Open Autonomous WAF

**The open-source Autonomous WAF for any WAF and any SIEM, with a human in the loop.**

[![ci](https://github.com/psiquis/open-autonomous-waf/actions/workflows/ci.yml/badge.svg)](https://github.com/psiquis/open-autonomous-waf/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue)](LICENSE)

[Quick start](#try-it-in-one-minute) · [Screenshots](#a-real-detection) · [WAF support](#waf-support) · [Roadmap](ROADMAP.md) · [Contributing](CONTRIBUTING.md) · [En español](docs/README.es.md)

Open Autonomous WAF (OAW) reads the web logs you already have, detects an anomalous change, builds a rule, replays it against your last 7 days of traffic and hands it to you written for your WAF, with the reason and the evidence. **A person always makes the decision.**

- **Any WAF:** 10 targets. **Any SIEM:** Splunk, OpenSearch, Cortex XSIAM, files and cloud logs.
- **Your model:** local with Ollama, or Anthropic, OpenAI, xAI, DeepSeek, OpenRouter and compatible APIs. Optional.
- **The LLM never writes or approves a rule.** It only receives figures and labels.
- **Multi-tenant console** for a SOC, in English and Spanish.

> **Status: 0.9, early.** Only Cloudflare has been tried against the real product (analytics reads and one rule created and withdrawn). Everything else is built from vendor documentation and tests. Run it in observation, never as your only defense.
>
> Independent project, not affiliated with Cloudflare. [Autonomous WAF](https://blog.cloudflare.com/autonomous-waf/) is the Cloudflare feature that inspired it. It is not a WAF: it sits next to yours and proposes.

## A real detection

On 31 December 2026 we pointed an AI pentesting tool at [ciberseguridad.blog](https://ciberseguridad.blog/autonomous-waf-cloudflare-cualquier-waf/), our own site. Ten minutes into the traffic peak, OAW raised a high severity alert and proposed a rule. It was not approved: it matched a shared network that legitimate visitors also use, which is why a person decides. The LLM panel did not answer that day (the provider rejected the key), so everything below comes from the engine alone.

![Overview with one pending alert](docs/img/oaw-overview-en.png)

![The alert, its evidence and the proposed rule](docs/img/oaw-alert-en.png)

| Queue | Figures and checks | Models |
| --- | --- | --- |
| ![Alert queue](docs/img/oaw-queue-en.png) | ![Rule, checks before approving and figures](docs/img/oaw-figures-en.png) | ![Agents and connections](docs/img/oaw-models-en.png) |

What Cloudflare saw at the same time:

![Cloudflare analytics during the test](docs/img/cf-trafico-30min.png)

## WAF support

| WAF | What the rule can express | Tried against the real product |
| --- | --- | --- |
| Cloudflare | Full. Can also create it, if you enable it | Yes: reads and one test write |
| AWS WAF | Full | No |
| F5 Distributed Cloud | Full | No |
| Google Cloud Armor | Full | No |
| Imperva | Partial | No |
| Akamai | Partial | No |
| Azure Front Door | Partial | No |
| Fastly | Mostly alert only | No |
| Azure Application Gateway | Mostly alert only | No |
| F5 BIG-IP | Mostly alert only | No |

**Have one of these? [Tell us if the rule is accepted](https://github.com/psiquis/open-autonomous-waf/issues/new?template=waf_verification.yml).** It is the most useful contribution right now.

## Try the console without installing anything

[`docs/demo/index.html`](docs/demo/index.html) is the SOC console in a single file, with its server replaced by code that runs in the browser. Download it (or clone the repository) and open it: GitHub shows the source, not the page. Choose a role and you get four invented clients with different WAFs, twelve services and alerts in every state. Decisions, notes, new clients and the language selector work until you reload. It makes no network request.

It shows how the console looks and behaves, not how the engine detects: the alerts are sample data, and nothing is connected to any WAF or SIEM. `python tools/build_static_demo.py` rebuilds it from the sources.

## Try it in one minute

You need Python 3.11 or later. The demo needs no Cloudflare account, SIEM or model.

```bash
git clone https://github.com/psiquis/open-autonomous-waf && cd open-autonomous-waf
python3 -m venv .venv && . .venv/bin/activate
pip install .
oaw server --demo
```

Open `http://127.0.0.1:8765/`: the console prints the demo users and their passwords. For the single-user panel, `oaw panel --demo`. A panel opens with a simulated account and three domains, each with a different attack. Go through the wizard, look at the alerts and approve a rule. If you have Ollama, choose your model and the explanations will be its own. In the console, `oaw demo` does the same in text.

## With your Cloudflare

```bash
oaw panel
```

The wizard takes you through four steps:

1. **WAF and domains.** Paste a Cloudflare API token and choose one domain, several or all of them. `Zone > Zone > Read` and `Zone > Analytics > Read` are enough to read.
2. **Where the logs come from.** Splunk, OpenSearch or Wazuh, Cortex XSIAM, or Cloudflare's own analytics if you have no SIEM.
3. **Model.** Qwen locally with Ollama, Claude through its API, or both: Qwen argues and Claude decides.
4. **Final settings.** Your sensitive paths, and whether the rule is to be created in Cloudflare when you approve it.

It then learns from the last 7 days and starts watching. It leaves the configuration in `oaw.toml` and the keys in `secrets.env`, readable only by your user. The panel listens only on your machine. If it runs on a server, open a tunnel with `ssh -L 8765:127.0.0.1:8765 server`.

**Cloudflare is the only WAF it can create rules in**, and only if you enable it and approve each one. Against the real Cloudflare API that creation has been tried once: a `managed_challenge` rule on one zone, withdrawn seconds later. For AWS, Azure, Akamai and F5 it writes the rule and you apply it.

Both the panel and the SOC console are in English and Spanish: choose in the header, or add `?lang=es` to the address. The command line and the explanations of the model are in English; on a server, notifications can be in English or Spanish per client.

### Which model to choose

| Option | For | Against |
| --- | --- | --- |
| Qwen, local | Nothing leaves your network, no cost per use | You need a capable machine |
| Claude through the API | Better judgement can be expected without your own hardware. Default: `claude-opus-5-6` | Cost per alert, and aggregated data leaves your network |
| Both | The debate runs locally and only the decision uses the API | Not measured, and two pieces to maintain |

The model only receives figures and labels: never an IP address, a User-Agent or a full path. The **debate**, one analyst that accuses, another that defends and a judge that decides, is experimental and off by default. We measured it with Qwen4 35B on the simulated scenarios:

| Situation | Single opinion | With debate |
| --- | --- | --- |
| Attacks (scanner and password reset abuse) | All recognized | All recognized |
| Marketing campaign | Always benign | Always benign |
| New version of an app (6 cases) | "Unsure" 6 of 6 | "Attack" 6 of 6 |
| Time per alert | About 10 s | About 40 s |

With the same model in the three roles, the defender gives up early and the judge takes that as proof. Claude has not been measured yet.

## SOC mode

For a team that watches the websites of several tenants. It is a web server with users, roles, a shared queue of alerts and a history of who did what. Each user only sees their own tenants. The engine is the same as in local mode. The pages call tenants "clients".

### Try it in five minutes

```bash
pip install .
oaw server --demo
```

Open `http://127.0.0.1:8765/`. The console prints three users with their passwords: `admin` (administrator), `ana` (analyst of the ACME tenant) and `lucia` (read-only on the Globex tenant). The tenants, the traffic and the Cloudflare account are simulated. The first load of the history takes a few seconds.

The client switcher in the header scopes the queue, the metrics, the audit log and the client pages, and stays in the address, so a view can be reloaded or shared.

### Setting it up

1. Start from [`examples/soc.toml`](examples/soc.toml). The minimum is `mode = "soc"` and `database`.
2. Create the first administrator. The password is asked for on the keyboard and needs at least 12 characters.

   ```bash
   oaw -c soc.toml users add admin --role admin
   oaw -c soc.toml server
   ```

3. Go to `http://127.0.0.1:8765/`, open **Clients** and register one.
4. On its page, add a **connection**: where the logs come from (type, address and secret). You can test it.
5. Add a **service**: WAF, connection, domain and sensitive paths. The server loads its history in the background.
6. Create the users of the analysts in **Users**.

The server listens without encryption. Using it from other machines needs TLS: a reverse proxy in front, or `--cert` and `--key`. The [operations guide](docs/soc.md) covers deployment, backups and what to do when something fails.

Your own tools (a SOAR, n8n, a script) use the same HTTP API with an **API token**, which each user creates under **Change my password**: `curl -H "Authorization: Bearer $OAW_TOKEN" https://soc.example.com/api/queue`. A token reads, or reads and decides on alerts, as its owner and never beyond; it does not administer. The [API reference](docs/api.md) has the routes, the limits and an example of each.

### Roles

| Role | Tenants it sees | What it can do |
| --- | --- | --- |
| Administrator (`admin`) | All | Everything: tenants, connections, services, notifications, users, the audit log of administration, and deciding |
| Analyst (`analyst`) | The ones assigned | See their alerts and status, approve, close, assign, take notes, record known actors and announce deployments |
| Read-only (`read-only`) | The ones assigned | See their alerts, status and history |

Everyone can change their own password.

**Dual approval.** In the services that require it, whoever approves an alert cannot be the one who creates the rule in the WAF: it takes two people with permission to decide. It is on when visitors notice the action (*managed challenge* or block). On a server it can only be turned off in the configuration file (see below). The wizard of local mode turns it off, because identities are not verified there.

"Assign" only lists people who have that tenant assigned. An administrator sees all tenants, but can only be assigned alerts of the ones they look after.

### WAFs: what Open Autonomous WAF does with each

The five below have the most detail. The full list of ten is in [WAF support](#waf-support). Only Cloudflare can create rules.

| WAF | Generates the rule to copy or download | Can create it in the WAF | Proposed action |
| --- | --- | --- | --- |
| Cloudflare | Yes | Yes, if enabled | `log`. The wizard proposes managed challenge if the zone is not Enterprise |
| AWS WAF | Yes | No | Count |
| Azure Front Door | Yes, without a path condition | No | Log |
| Akamai | Yes, without a path condition | No | Alert |
| F5 Distributed Cloud | Yes | No | `NEXT_POLICY`, with expiry. `DENY` only if blocking is allowed |

Creating the rule in Cloudflare is off by default, for the server and for each service. All three are needed, besides a person pressing the button and confirming:

- `allow_apply = true` in `[cloudflare]`.
- `allow_apply = true` in the service.
- A token with `Zone > Zone WAF > Edit`. On a server it has to be the token of a Cloudflare connection of that client, and the domain has to be visible with it.

The default action is `log`, which affects nobody, but Cloudflare only accepts it in Enterprise zones. In the others the rule is generated to be copied, and OAW only creates it if the service chooses `waf_options = { action = "managed_challenge" }` and also `allow_visitor_impact = true`. The `block` action also requires `allow_block = true`.

What relaxes a safeguard is not set from the console. In local mode those keys go in the service, in `oaw.toml`. On a server they go in the server configuration file and nowhere else:

```toml
[permissions."acme/shop"]          # or "acme/*"
allow_visitor_impact = true
allow_block = true
dual_approval = false
```

OAW withdraws the rule it created when it expires (24 hours, set with `expiry_hours`) or when the alert is closed. The server has to be running for that. Rules you copy by hand you have to remove yourself.

### Deploy to: where each rule goes

Each service can record where its rules have to be applied. Every proposal carries it (console, panel, `oaw show`, Teams, Slack, webhook and the CSV report), together with the client, the domain, the console path to follow (general guidance: menus change between versions), the initial action and its effect, and when to remove the rule.

| WAF | Fields of the deployment target (`target`) |
| --- | --- |
| Cloudflare | Zone name and, optionally, account. The zone id is the `zone` of the service, and the phase is always `http_request_firewall_custom` |
| AWS WAF | Account id, web ACL name, scope (`REGIONAL` or `CLOUDFRONT`), region and, optionally, ARN |
| Azure Front Door | Subscription, resource group, WAF policy name |
| Akamai | Security configuration name or id, security policy id, contract id or account switch key and, optionally, configuration version |
| F5 Distributed Cloud | Tenant, namespace, HTTP load balancer name |

```toml
[services.blog.target]
web_acl = "blog-acl"
scope = "REGIONAL"
region = "eu-west-1"
```

Apart from those marked optional, the fields have to be filled in before a rule of that service can be approved (on a server). What is filled in is checked for its format, not against the product.

### Log sources

| Source | What is asked when registering it | Tested against |
| --- | --- | --- |
| Cloudflare analytics | API token. Only usable if the WAF is Cloudflare | One real domain, in local mode. The data is sampled |
| Splunk | Address, token and query | A server that imitates its API |
| Cortex XSIAM | Address, key identifier and API key, query | A server that imitates its API |
| OpenSearch, Wazuh, Elasticsearch | Address, user and password or key, index | A real OpenSearch in continuous integration. Wazuh and Elasticsearch, no |

JSON line files are only used in local mode.

### Sending alerts to a SOAR

A channel of type `webhook` sends each alert as signed JSON with a versioned body (`schema: 1` and an `event` field): [the contract](docs/webhook.md), with every field, the signature and how delivery and retries work, and its [JSON Schema](docs/webhook.schema.json). Examples to start from, in [`examples/integrations/`](examples/integrations/):

| Example | What it is | Tested against the product |
| --- | --- | --- |
| [`xsoar/`](examples/integrations/xsoar/README.md) | Cortex XSOAR with the Generic Webhook integration: field mapping, classifier and a playbook outline. The calls back need API tokens, which are not released yet | No |
| [`n8n/`](examples/integrations/n8n/README.md) | A workflow to import: webhook, signature check, a condition, Slack and email placeholders | No. The code of its signature check is run by the tests, outside n8n |
| [`generic/`](examples/integrations/generic/README.md) | A script that checks the signature, standard library only | Run by the tests |

## How it works

1. **Reads** the last 10-minute window. If it arrives incomplete, it does not decide.
2. **Detects** which values of JA4, ASN, User-Agent, method or path have grown compared with the week, with the same time of day and, with 14 days of history or more (`min_weekday_days`), with the same day of the week (Cohen's h).
3. **Checks behavior.** Two signals are needed, at least one of them hostile: many errors, probing for paths that do not exist, or insistence on a sensitive path.
4. **Builds** every combination of one to five conditions that your WAF can express. It never uses the IP address.
5. **Replays** each against the history. Those that survive touch at most 0.1% (Wilson upper bound, on the whole history and on each half by alternate days) and explain at least half of the total excess of the window. If none gets there alone, it proposes up to three that do together.
6. **Stays quiet** about rules if none is left. It reports the attack, without a rule.
7. **Explains**, if you have configured an LLM. The model can veto the rule, but not write it.

It also compares the **volume** with the same time on other days: requests or failures of a sensitive path, or the total. If it has multiplied by `volume_factor` (3), there are at least `min_volume_excess` (300) extra requests and it is above the 95th percentile, it raises an alert. That signal **never proposes a rule**. It needs at least 12 windows of that time of day.

What the WAF had already stopped does not count. **Known actors** (an integration, a crawler, the scanner you hired) are left out of the analysis and no rule touches them. They are recorded in the panel or in the configuration:

```toml
[[services.shop.known_actors]]
asn = 64600            # or ua = "...", or both
note = "billing integration"
expires = 2027-06-30   # optional in the file; required from the console, at most 180 days ahead
```

A known actor is an open door: whoever comes from that network or carries that text raises no alert. Give it an expiry date and be specific.

The detection is statistical and always gives the same result with the same data.

### What the 0.1% limit means

The Wilson bound is an optimistic estimate, not a guarantee:

- It assumes every request is independent of the others. They are not: they arrive by session, tenant and hour.
- With sampled data (Cloudflare analytics) the counts are already estimates.
- The rule is chosen among thousands of combinations with the same history, without correcting for multiple comparisons.
- Looking at each half of the history discards rules that only look harmless on the whole. It is not out-of-sample validation: both halves take part in the choice.

## Without the panel, with files

For a server, a container or several services at once.

**1. Configure.** Start from [`examples/oaw.toml`](examples/oaw.toml) (Splunk), [`opensearch.toml`](examples/opensearch.toml) or [`xsiam.toml`](examples/xsiam.toml). What matters most is `paths` and `sensitive_paths`: without them it cannot tell an abuse of your login page apart. `oaw paths --service shop` suggests prefixes.

**2. Check** the connection, the fields and the LLM:

```bash
export SPLUNK_TOKEN=... TEAMS_WEBHOOK=...
oaw -c oaw.toml check
```

**3. Load the history.** If you skip this step it gives no opinion until it has gathered six days:

```bash
oaw -c oaw.toml backfill
```

**4. Run:**

```bash
oaw -c oaw.toml run --loop      # or without --loop, from cron
```

With Docker: `cp .env.example .env`, leave your `oaw.toml` in the folder and run `docker compose up -d`. The history is loaded with `docker compose run --rm oaw backfill`. For systemd there is a [unit](examples/systemd/oaw.service). `oaw health` ends with an error if some service falls behind.

### Day to day

```bash
oaw proposals --status pending
oaw show 08793283                                   # reason, evidence and rule
oaw show 08793283 --rule-only > rule.json
oaw approve 08793283 --person ana --reason "confirmed scanner"
oaw legitimate 08793283 --person ana --reason "it is our supplier"
oaw handled-elsewhere 08793283 --person ana --reason "IP blocked at the load balancer"
oaw mark-applied 08793283 --person ana --reason "rule added in Akamai" --ticket CHG-1042
oaw deployment --service shop --hours 4 --person ana --reason "app 9.0"
oaw report                                          # hit rate according to the reviews
```

- **Approve** does not touch the WAF. It records the decision, sets a 24-hour expiry and notifies when it is due. With `--apply`, and only with `allow_apply = true` both in `[cloudflare]` and in the service, it also creates the rule in Cloudflare and withdraws it on expiry.
- **Legitimate** (and `reject`) returns that traffic to the baseline. **Handled elsewhere** closes it as an attack solved without the rule, and it does not return to the baseline.
- **Mark applied** or **withdrawn** records what you have done by hand in a WAF that Open Autonomous WAF does not write to.
- **Deployment** is for release days. A brand-new fingerprint has zero impact on the history and may still be your app.

### Before applying a rule

| WAF | Proposed action | Bear in mind |
| --- | --- | --- |
| Cloudflare | `log` | `log` is Enterprise only: without that plan choose `managed_challenge`. JA4 needs Bot Management on Enterprise. |
| AWS WAF | Count | The AWS WAF log does not carry the response of the origin. Use the CloudFront or load balancer access logs. |
| Azure Front Door | Log | It does not use the path. ASN needs API 2026-04-01 and JA4 may need Microsoft to enable it. |
| Akamai | Alert | It does not use the path. The ASN goes in a client list that you create. |
| F5 Distributed Cloud | `NEXT_POLICY`, with expiry | It does not block, but the matching traffic skips the rest of that policy. It has not been tried against F5: test it in pre-production first. |

If you lack one of the pieces, remove it with `conditions = ["asn", "ua", "method", "path"]`. The engine will look for the rule without it, instead of trimming one already replayed.

## What is tested and what is not

`oaw evaluate` measures the engine with simulated traffic. These are the results, with 60 repetitions per scenario. They are the same with the conditions of Cloudflare and with those of Akamai:

| Scenario | Decision |
| --- | --- |
| Scanner, agent rotating IP addresses, password reset abuse, document theft | Alert with a rule, 60 of 60 in each |
| Attacker copying the fingerprint, network and browser of your users | Alert without a rule, 60 of 60 |
| Normal traffic, marketing campaign, new version of the app | No rule proposed in 180 windows. The campaign, which triples the traffic, raises a volume alert in 30 of its 60 |

Read the table knowing how easy the simulator is: its legitimate traffic has 4 JA4 fingerprints and 5 networks, and each of those four attacks brings a fingerprint or network the visitors do not have, with 20 to 50% of the requests of the window.

The rules covered all the simulated hostile traffic and touched no legitimate traffic in the next window. **These are clean attacks in a simulator written by whoever wrote the engine. With real traffic the numbers will be worse.**

`oaw evaluate` also includes hard cases, and several turn out badly. They are in [What it does not detect](docs/soc.md#what-it-does-not-detect).

### A real week

Between 22 and 29 December 2026 we ran the traffic of ciberseguridad.blog, read from Cloudflare analytics, through the engine: about 298,000 requests in 1,008 windows, each against its previous 7 days, with Qwen4 35B and without JA4. The classification was done afterwards, by looking at the requested paths.

| What was behind it | First pass | After fixing the 429 |
| --- | --- | --- |
| Search for secrets and admin panels (`.env`, backups, `.php`) | 24 | 26 |
| Exploration of the content manager | 8 | 13 |
| Crawlers reading articles fast | 18 | 0 |
| Others, almost all with an "unsure" verdict | 16 | 16 |
| **Total alerts** | **66** | **55** |

- **The fault it uncovered.** The engine counted as an error of the attacker the 429 with which Cloudflare was slowing the crawlers down. It is fixed, and the improvement was measured on the same data, so it is no independent proof.
- **Only 5 alerts carried a rule.** Without JA4 it is hard to separate a scanner from the rest of its network. In 42 of the 55, almost everything came from a single IP address, where a rate limit fits better. Open Autonomous WAF now says so.
- **The rules arrived late.** In the 24 hours after each proposal, the five together would have touched one request. A short scan is over before anyone approves anything. The value is in long campaigns.

- **Tested automatically:** the OpenSearch connector against a real server, the AWS rule against the botocore schema, the Azure names against its SDK, and that the Cloudflare and AWS rules select the same requests that were replayed.
- **Tested by hand:** reading from Cloudflare with a real domain, and the instructions and format the LLM receives, with Qwen4 35B on Ollama. It recognized 15 of 15 simulated attacks, at about 9 seconds per alert on a home PC. Claude and the OpenAI-compatible APIs have not been measured. Those measurements were made with the Spanish prompts of 0.4.0; the English prompts of 0.5.0 have not been measured.
- **The console:** `tests/soc_walkthrough.py` drives the SOC server, the local panel (both in demo mode) and the static demo in Chromium, in both languages, at 1440 and 390 px. It is run by hand, not in continuous integration.
- **Barely tested against the real product:** creating and withdrawing rules in Cloudflare. It was done once, on one zone: a `managed_challenge` rule, added after the two existing custom rules and withdrawn seconds later by closing the alert. Not seen for real: the rule matching traffic, withdrawal on expiry, the `log` action of Enterprise plans.
- **Not tested against the real product:** the Splunk and XSIAM connectors (tested against a server that imitates their API), the Teams and Slack notifications, the XSOAR and n8n examples, and applying the rules in any WAF other than the single Cloudflare test. The console paths of "Deploy to" were written from product knowledge and have not been checked in those consoles.
- **Not tested at all:** other browsers than Chromium, screen readers, physical phones, and the console with hundreds of clients or thousands of alerts.

Start with a month in silence, without applying anything, and look at `oaw report`.

## Known limits

- **Slow attacks.** Below 3 or 4% of the traffic of the window it does not see them. You can define the same service twice, with `window_minutes = 10` and with `360`.
- **Poisoned baseline.** Whoever injects traffic with their own fingerprint during the previous week makes the rule worse or impossible.
- **Sampled data.** Cloudflare analytics are estimates: fine for trying it out, not for serious decisions. Use the full log.
- **Attacks that look like visitors.** See [What it does not detect](docs/soc.md#what-it-does-not-detect).
- **Size.** Each window is loaded in memory: 500,000 records by default (`max_events`), 1,000,000 at most. Group in the query, as in the Splunk example.
- **Attacks without a rule.** Their traffic goes into the baseline, so a scanner that returns every day is harder to isolate.
- **Time of day and weekday are UTC.** "The same hour" and "the same day of the week" are computed in UTC. After a daylight saving change, a site that follows local time is compared with the neighbouring hour until the history catches up.
- **Encoded paths.** The path is compared as it is in the log. If your WAF normalizes it before evaluating, the result may differ.

## Upgrading to 0.9.0

Version 0.9.0 renames the package, the environment variables, the HTTP headers, the default files and the prefix of the rules, and keeps no aliases. Withdraw the rules that are in place first, then install it in a new virtual environment and rename your files and variables. The full list is under "Breaking" in the [changelog](CHANGELOG.md).

## Upgrading from 0.6.0

The database migrates on its own to schema 8; back it up first. Read "Before upgrading" in the [changelog](CHANGELOG.md): permissions that move to the server file, required deployment fields and `max_events`.

## Upgrading from 0.5.0

Fill in the deployment target of each service when you can. Scripts that read the CSV report by column position get six new columns at the end.

## Upgrading from 0.4.0 or earlier

There is no conversion: start with a new configuration and a new database.

## Security and contributing

Read [SECURITY.md](SECURITY.md) and [CONTRIBUTING.md](CONTRIBUTING.md). [Apache 2.0](LICENSE) license.
