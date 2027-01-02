<p align="center"><img src="docs/img/banner.png" alt="Open Autonomous WAF: WAF rules from your own logs" width="100%"></p>

# Open Autonomous WAF

**Rule proposals for the WAF you already have, from the logs you already have. A person decides.**

[![ci](https://github.com/psiquis/open-autonomous-waf/actions/workflows/ci.yml/badge.svg)](https://github.com/psiquis/open-autonomous-waf/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue)](LICENSE)

**[Live demo](https://psiquis.github.io/open-autonomous-waf/demo/)** · [Quick start](#quick-start) · [A real detection](#a-real-detection) · [WAF support](#waf-support) · [Documentation](#documentation) · [Roadmap](ROADMAP.md) · [En español](docs/README.es.md)

Open Autonomous WAF (OAW) reads the web logs you already have, detects an anomalous change, builds a rule, replays it against your last 7 days of traffic and hands it to you written for your WAF, with the reason and the evidence. **A person always makes the decision.**

[![The rule OAW proposed during a real test, with its reason and its impact](docs/img/oaw-rule-en.png)](https://psiquis.github.io/open-autonomous-waf/demo/)

*A rule OAW proposed while an AI pentesting tool was running against our own site. We rejected it, and [the reason](#a-real-detection) is why a person decides. Click the picture to open the live demo.*

- **10 WAFs.** One verified against the real product (Cloudflare), nine written from vendor documentation.
- **Your logs.** Splunk, OpenSearch, Cortex XSIAM, or the log API of Cloudflare, AWS, Azure and F5 Distributed Cloud.
- **Your model, or none.** Local with Ollama, or Anthropic, OpenAI, xAI, DeepSeek, OpenRouter and compatible APIs. It only receives figures and labels, and it never writes or approves a rule.
- **A multi-tenant SOC console**, in English and Spanish, with roles and [access profiles](docs/soc.md#access-profiles), dual approval, an optional second factor and an audit log.
- **Made to be integrated.** A signed webhook with a versioned contract for your SOAR or n8n, and an HTTP API with tokens.

> **Status: 0.13, early.** Only Cloudflare has been tried against the real product (analytics reads and one rule created and withdrawn). Everything else is built from vendor documentation and tests. Run it in observation, never as your only defense.
>
> It is not a WAF: it sits next to yours and proposes. Independent project, not affiliated with Cloudflare, whose [Autonomous WAF](https://blog.cloudflare.com/autonomous-waf/) inspired it.

## Quick start

**In your browser, with nothing to install:** open the [live demo](https://psiquis.github.io/open-autonomous-waf/demo/). It is the SOC console with simulated clients and alerts, in a single page that makes no network requests. It shows how the console behaves, not how the engine detects. You can also download [that page](docs/demo/index.html) and open it offline.

**On your machine, with the engine running:** you need Python 3.11 or later on Linux. On Windows use WSL or Docker: the command does not start natively there. macOS has not been tested. The demo needs no Cloudflare account, SIEM or model.

```bash
git clone https://github.com/psiquis/open-autonomous-waf && cd open-autonomous-waf
python3 -m venv .venv && . .venv/bin/activate
pip install .
oaw server --demo
```

Open `http://127.0.0.1:8765/`. The terminal prints three demo users and their passwords. You get the SOC console with simulated clients, traffic and alerts: open one, read the evidence and the rule, approve it or close it.

## A real detection

On 31 December 2026 we pointed an AI pentesting tool at [ciberseguridad.blog](https://ciberseguridad.blog/autonomous-waf-cloudflare-cualquier-waf/), our own site. Ten minutes into the traffic peak, OAW raised a high severity alert and proposed a rule.

![Overview with one pending alert](docs/img/oaw-overview-en.png)

![The alert, its evidence and the proposed rule](docs/img/oaw-alert-en.png)

- **What the analyst did.** The rule was not approved: it matched a shared network that legitimate visitors also use. That is why a person decides.
- **What the review panel said.** During the live test it did not answer, because the OpenRouter key entered was a management key, not an API key: the screenshots show that. Run again later the same day on the same stored alert with a valid key, 3 of 3 reviewers said "attack", with medium confidence, in about 20 seconds, and two of them independently flagged that the source network (AS13335) is shared and could be an own tool.

One case, not a measurement. The full account and more screenshots are in [docs/real-detection.md](docs/real-detection.md).

## WAF support

| WAF | What the rule can express | Read its logs through its own API | Tried against the real product |
| --- | --- | --- | --- |
| [Cloudflare](docs/waf/cloudflare.md) | Full. OAW can also create it, if you enable it | Yes (sampled) | Yes: reads and one test write |
| [AWS WAF](docs/waf/aws.md) | Full | Experimental | No |
| [F5 Distributed Cloud](docs/waf/f5_xc.md) | Full | Experimental (sampled) | No |
| [Google Cloud Armor](docs/waf/gcp_armor.md) | Full on global backend policies | Planned | No |
| [Azure Front Door](docs/waf/azure_fd.md) | Partial: no path | Experimental | No |
| [Akamai](docs/waf/akamai.md) | Partial: no path, no JA4 | No | No |
| [Imperva](docs/waf/imperva.md) | Partial: network and method only | No | No |
| [Fastly](docs/waf/fastly.md) | Mostly alert only | No | No |
| [Azure Application Gateway](docs/waf/azure_appgw.md) | Mostly alert only | Experimental | No |
| [F5 BIG-IP](docs/waf/f5_bigip.md) | Mostly alert only | No | No |

The shape of the rules for six of these products has also been [compared with the definitions their vendors publish](docs/verify-a-waf.md#what-was-already-checked-without-the-product), which is not the same as trying them.

A SIEM (Splunk, OpenSearch, Wazuh, Elasticsearch, Cortex XSIAM) works as the log source for every WAF. "Mostly alert only" means the rule OAW writes for that product cannot use the network or JA4, so few rules pass the replay against your history.

**Have one of these? [Tell us if the rule is accepted](https://github.com/psiquis/open-autonomous-waf/issues/new?template=waf_verification.yml).** It is the most useful contribution right now. For F5 Distributed Cloud, Akamai, Imperva and Azure Front Door there are [ten-minute steps that change no traffic](docs/verify-a-waf.md).

## How it works

```mermaid
flowchart LR
    logs["Your logs<br/>SIEM or WAF API"] --> engine["Engine<br/>detect, build, replay"]
    engine --> store[("Alerts and history")]
    store --> review["Review panel<br/>optional models"]
    review --> store
    store --> console["Console and<br/>notifications"]
    console --> person(["A person decides"])
    person --> waf["Your WAF"]
```

1. **Reads** the last 10-minute window of traffic.
2. **Detects** which fingerprints (JA4), networks, User-Agents, methods or paths have grown against the previous week.
3. **Checks behavior**: it needs two signals, at least one hostile (errors, probing, insistence on a sensitive path).
4. **Builds** every combination of conditions your WAF can express. Never the IP address.
5. **Replays** each one against your history. A rule survives if it would have touched at most 0.1% of past traffic and explains at least half of the excess.
6. **Stays quiet** about rules if none survives: you get the alert without one.
7. **Explains**, and optionally asks up to three models for a second opinion. They can hold a rule back, never approve one.

The detail is in [How it decides](docs/how-it-works.md) and the picture of the parts in [Architecture](docs/architecture.md).

## How it compares

| | What it does | What is different in OAW |
| --- | --- | --- |
| CrowdSec | Detects bad behavior in logs and HTTP requests, shares a blocklist of addresses and blocks through its own components | OAW never writes a rule on an IP address and blocks nothing on its own. It writes a rule for the WAF you already have, and a person approves it |
| Coraza or ModSecurity with the Core Rule Set | Inspects every request, in the path of the traffic, against a general set of rules | OAW is not in the path. It reads the logs afterwards and proposes one narrow rule for what changed in your traffic |
| The automatic features of your WAF | Work inside one product | OAW works from the outside, writes for ten products (one verified so far) and shows the evidence and the traffic the rule would have touched |

They solve different problems and can run together.

## What it does not do

- It does not block anything on its own, and it has no setting to do so.
- It does not see slow attacks (below 3 or 4% of the traffic of a window) or attackers that look like your visitors.
- It has no benchmark on labelled traffic: it has been measured on simulated scenarios and on one real week of one site.
- It has no single sign-on yet, and no high availability. The second factor is optional and cannot be forced.

Read [What is tested and known limits](docs/testing-and-limits.md) before trusting an alert. Start with a month in silence, without applying anything.

## Documentation

| To | Read |
| --- | --- |
| Try it on one machine, with a wizard or a file | [Local mode](docs/local-mode.md) |
| Run it for a team and several clients | [SOC server: operations guide](docs/soc.md), with [Caddy](examples/Caddyfile) and [nginx](examples/nginx/oaw.conf) examples |
| Configure WAFs, rule creation and log sources | [Configuration](docs/configuration.md), [log sources](docs/log-sources.md), [one page per WAF](docs/waf/) |
| Choose and configure models | [Models and the review panel](docs/models.md) |
| Connect a SOAR, n8n or a script | [Webhook contract](docs/webhook.md), [HTTP API and tokens](docs/api.md), [examples](examples/integrations/) |
| Know what is sent, and to whom | [What leaves your network](docs/data-leaving-the-network.md), [SECURITY.md](SECURITY.md) |
| Understand it | [How it decides](docs/how-it-works.md), [architecture](docs/architecture.md), [glossary](docs/GLOSSARY.md), [FAQ](docs/faq.md) |
| Judge it | [What is tested and known limits](docs/testing-and-limits.md), [a real detection](docs/real-detection.md) |
| Upgrade | [Upgrading](docs/upgrading.md), [changelog](CHANGELOG.md) |

## Integrations

- **Webhook contract.** A `webhook` channel sends each alert as signed JSON with a versioned body (`schema: 1` and an `event` field): [docs/webhook.md](docs/webhook.md), with its [JSON Schema](docs/webhook.schema.json). Starting points for [Cortex XSOAR](examples/integrations/xsoar/README.md), [n8n](examples/integrations/n8n/README.md) and a [signature checker](examples/integrations/generic/README.md) are in `examples/integrations/`. The n8n one has been tried once, without sending to Slack or email; the XSOAR one has not been tried against the product.
- **API with tokens.** Your tools call the same HTTP API as the SOC console with `Authorization: Bearer oaw_...`. A token reads, or reads and decides, as its owner; it never administers and never creates or withdraws a rule in a WAF: [docs/api.md](docs/api.md).
- **Optional second factor.** Each user can turn on TOTP for their own account, with recovery codes. Nothing forces it: [operations guide](docs/soc.md#second-factor-and-api-tokens) and [what it covers](SECURITY.md#what-it-does-not-protect-and-what-is-assumed).
- **Notifications.** Teams, Slack, email and the webhook, each channel with the events it wants, from a new alert to a rule removed. Email with your own subject and template, copies, and an optional Postfix in Compose: [docs/notifications.md](docs/notifications.md).
- `oaw export` writes proposals and decisions as JSON lines.

## How it is built

Most of the code is written by an AI coding agent under the direction of one maintainer, and the commits say so. Do not take it on trust. What you can check is more than 1,500 tests on three versions of Python, strict typing, a page that says [what has not been tested](docs/testing-and-limits.md), and a design where neither the engine nor a model can apply a rule.

## Contributing

| If you have | You can |
| --- | --- |
| Ten minutes | Open the [live demo](https://psiquis.github.io/open-autonomous-waf/demo/) in Firefox, Safari or on a phone and say what breaks |
| One of the nine unverified WAFs | Paste a generated rule into a test policy and [report what happened](https://github.com/psiquis/open-autonomous-waf/issues/new?template=waf_verification.yml). It is the most useful contribution right now |
| An hour | Take a [good first issue](https://github.com/psiquis/open-autonomous-waf/issues?q=is%3Aissue%20is%3Aopen%20label%3A%22good%20first%20issue%22). Several already have the test written: make it pass |
| Real traffic | Tell us what it detected, above all when it got it wrong |

[CONTRIBUTING.md](CONTRIBUTING.md) has the setup. Questions go where [SUPPORT.md](SUPPORT.md) says, vulnerabilities where [SECURITY.md](SECURITY.md) says.

[Apache 2.0](LICENSE) license.
