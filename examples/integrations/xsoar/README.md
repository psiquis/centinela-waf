# Open Autonomous WAF alerts in Cortex XSOAR

How to turn each alert into an XSOAR incident with the **Generic Webhook** integration, which fields to map, and a playbook that enriches, asks an analyst and answers back to Open Autonomous WAF.

**This has not been tested against a real Cortex XSOAR.** It was written from the [webhook contract](../../../docs/webhook.md), which the project does test, and from knowledge of XSOAR 6 and 8. Nothing here is an exported XSOAR object: the mapper is a table to type in, and [`playbook-outline.yml`](playbook-outline.yml) is an outline to build from, not a file to import. [What to verify](#what-to-verify) lists what we could not check.

## 1. Receiving the alert

1. Install the *Generic Webhook* content pack and add an instance. It is a long-running integration: it listens on the port you give it, and XSOAR can also publish it under its own address (in XSOAR 6, `https://<server>/instance/execute/<instance name>`). Set the incident type to the one of step 3, or leave it empty and use the classifier.
2. In Open Autonomous WAF add a channel of type `webhook` with that address and a signing key.

**About authentication, read this.** The Generic Webhook integration authenticates callers with a user and password or with a header that you choose. A webhook channel of Open Autonomous WAF sends neither: it signs the body (`X-OAW-Signature`) and refuses addresses with credentials in them. And the integration does not check that signature, nor can a playbook do it afterwards, because the signature is over the raw bytes and XSOAR only keeps the parsed JSON. So choose one:

- **A relay that verifies and forwards (recommended).** Something small in front of XSOAR checks the signature and calls the Generic Webhook with the credentials XSOAR expects: the [n8n workflow](../n8n/README.md) with an HTTP Request node in place of Slack, or a few lines around [`verify_signature.py`](../generic/verify_signature.py). Forward the body as it came.
- **Straight to XSOAR, restricted by network.** No credentials on the instance, and a firewall that only lets the address of the Open Autonomous WAF server reach that port. The signature is then not checked by anybody: whoever can reach the port can create incidents.

## 2. Mapping (incoming mapper)

Create the incident fields first (Settings > Objects Setup > Fields); the machine names below are suggestions.

| OAW field | XSOAR incident field | Type | Notes |
| --- | --- | --- | --- |
| `title` | `name` | (system) | Already in the language of the client. |
| `window_start` | `occurred` | (system) | Unix seconds: convert with a transformer (`TimeStampToDate`). |
| `priority` | `severity` | (system) | `1` to High (3), `2` to Medium (2), `3` to Low (1). |
| `detail` | `details` | (system) | Array of lines: join with a line break. Plain text. |
| `id` | `oawalertid` | Short text | The key for everything else: API calls, deduplication. |
| `event` | `oawevent` | Short text | `alert.created`, `alert.reminder`, `alert.expired`, `rule.expired`, `rule.withdrawal_due`, `notice`. |
| `tenant` | `oawtenant` | Short text | Client. `local` outside SOC mode. |
| `service` | `oawservice` | Short text | |
| `status` | `oawstatus` | Short text | State when it was sent; it goes stale. Ask the API for the current one. |
| `decision` | `oawdecision` | Short text | `alert_with_rule`, `alert_without_rule`, `volume_alert`, `window_not_analyzed`. |
| `waf` | `oawwaf` | Short text | Empty without a rule. |
| `action` | `oawruleaction` | Short text | What the rule would do: `log`, `managed_challenge`, `block`, … |
| `rule` | `oawrule` | Long text | The rule to paste into the WAF. |
| `neutral_rule` | `oawneutralrule` | Long text (JSON) | The same rule, vendor independent. |
| `expires` | `oawruleexpires` | Date | Unix seconds; empty until approved. |
| `brief.verdict` | `oawverdict` | Short text | `attack`, `benign`, `unsure`. |
| `brief.confidence` | `oawconfidence` | Short text | |
| `brief.headline` | `oawheadline` | Short text | |
| `panel.advises_against` | `oawpaneladvisesagainst` | Boolean | Only when a review panel of models read the alert; `panel` is `null` otherwise. |
| `data.measurements.requests` | `oawrequests` | Number | |
| `data.measurements.share_pct` | `oawtrafficshare` | Number | Percentage of the traffic of the window. |
| `data.context.asns` | `oawasns` | Grid or long text | Network number, name and requests. |
| `link` | `oawconsolelink` | URL | Empty unless the server has `public_url`. |

There is no client address to map to an indicator: the body carries how many addresses, never which ones. What can become indicators is the JA4 fingerprint and the network numbers (`neutral_rule.ja4`, `neutral_rule.asn`, `data.context.asns`).

Text in `brief`, `panel` and the note of a known actor may have been written by a model or typed by a person: map it to plain text fields, not to Markdown or HTML ones.

## 3. Classifier and incident types

Classify on `event`:

| `event` | Incident type | Playbook |
| --- | --- | --- |
| `alert.created` | `OAW Alert` | The outline below. |
| `alert.reminder` | `OAW Alert` | Do not open a second incident: a pre-process rule that finds an open incident with the same `oawalertid` and links or drops the new one. |
| `rule.expired`, `rule.withdrawal_due` | `OAW Rule Expiry` | A task for whoever has to remove the rule from the WAF. |
| `notice` | `OAW Notice`, or drop | For the people who run the server, not for analysts. |
| anything else | drop, or a default type | New events can be added without notice within schema 1. |

Delivery is at least once: use the same pre-process rule on `oawalertid` and `oawevent` to drop a repeated `alert.created`.

## 4. Playbook

[`playbook-outline.yml`](playbook-outline.yml) describes the tasks: read the alert again from the API, enrich, ask an analyst, send the decision back, hand an approved rule to a person who creates it in the console, close the incident.

### Calling back (requires 0.10 or later)

The calls back use an API token: `Authorization: Bearer oaw_…`. **API tokens exist from 0.10.** Create one of scope `decide` in the console, owned by a user that sees only the clients this playbook serves. A `/api/v1/` prefix is planned; the paths below are the ones of 0.10, so check [`docs/api.md`](../../../docs/api.md) of the version you install.

```
GET  https://oaw.example/api/proposals/<id>
Authorization: Bearer oaw_…

POST https://oaw.example/api/proposals/<id>/decide
Authorization: Bearer oaw_…
Content-Type: application/json

{"action": "legitimate", "reason": "Monitoring of a partner, confirmed by the client", "ticket": "XSOAR-1234"}
```

With a token `action` is one of `approve`, `reject`, `legitimate`, `handled_elsewhere`, `mark_applied`, `mark_withdrawn`. `reason` is required for all of them except `mark_withdrawn`; `ticket` is optional, up to 100 printable characters. The answer carries `status`, `expires` and `applied`.

**A token never creates or withdraws a rule in a WAF.** `apply` is refused (`403`, `token_cannot_apply`): the playbook can `approve`, which records the decision, and a person then creates the rule from the console, so the "approve" branch ends in a task for a person. Closing an alert whose rule the server already created in a WAF is refused too (`403`, `token_cannot_withdraw`), because that would withdraw it: send that case to the console as well. For the rest a token decides as its owner does: dual approval and the clients it can see apply the same.

Keep the token in XSOAR credentials, never in the playbook. Store the server address in the integration instance, and do not take it from the incident: `link` comes in the body, and a playbook that calls whatever address the body names can be pointed elsewhere by whoever can post to the webhook.

## What to verify

- The address under which your XSOAR version publishes a Generic Webhook instance, and whether your edition (8, SaaS) allows it at all.
- How the integration builds the incident from a body that has no `raw_json` key: the mapper above assumes the whole body is available to map from.
- The names of the transformers, and that `occurred` takes the converted time.
- That a pre-process rule can match on the custom fields at the time it runs.
- Everything under "Calling back": it was written from the API reference and has not been run from XSOAR.
