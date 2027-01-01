# Open Autonomous WAF alerts in Cortex XSOAR

How to turn each alert into an XSOAR incident with the **Generic Webhook** integration, which fields to map, and a playbook that enriches, asks an analyst and answers back to Open Autonomous WAF.

**This has not been tested against a real Cortex XSOAR.** It was written from the [webhook contract](../../../docs/webhook.md), which the project does test, and from knowledge of XSOAR 6 and 8. Nothing here is an exported XSOAR object: the mapper is a table to type in, and [`playbook-outline.yml`](playbook-outline.yml) is an outline to build from, not a file to import. [What to verify](#what-to-verify) lists what we could not check.

## 1. Receiving the alert

1. Install the *Generic Webhook* content pack and add an instance. It is a long-running integration. Where it listens depends on your version: the [integration reference](https://xsoar.pan.dev/docs/reference/integrations/generic-webhook) gives `https://<server>/instance/execute/<instance name>` for XSOAR 6 and `https://ext-<tenant>/xsoar/instance/execute/<instance name>` for XSOAR 8. Set the incident type to the one of step 3, or leave it empty and use the classifier.
2. Give the instance credentials, and give the same ones to the channel. The reference describes two ways:

   | On the instance | On the channel (server file; in the console, "Authentication of the request") |
   | --- | --- |
   | A user and a password (Basic; required on XSOAR 8 cloud) | `auth_user = "oaw"` and `auth_env` with the password |
   | Username `_header:X-Auth-Token` and the value as password (XSOAR 6 only) | `auth_header = "X-Auth-Token"` and `auth_env` with the same value |

3. In Open Autonomous WAF add a channel of type `webhook` with that address, those credentials and these events:

   ```toml
   [[notifications]]
   type = "webhook"
   url_env = "XSOAR_WEBHOOK"
   auth_user = "oaw"
   auth_env = "XSOAR_WEBHOOK_PASSWORD"
   events = ["alert.created", "alert.reminder", "alert.expired", "rule.expired", "rule.withdrawal_due",
             "alert.reviewed", "alert.approved", "alert.closed", "rule.applied", "rule.withdrawn"]
   ```

4. Use "Send a test event" on the client page: XSOAR should create one incident from a `notice`.

**What this authenticates and what it does not.** XSOAR now refuses a caller without the credential. It still does not check `X-OAW-Signature`, and a playbook cannot do it afterwards, because the signature is over the raw bytes and XSOAR keeps the parsed JSON. The credential is sent with every request, so use `https`, and let only the Open Autonomous WAF server reach the port. If you need the signature checked, put a relay in front that verifies it and forwards the body as it came: the [n8n workflow](../n8n/README.md) with an HTTP Request node, or a few lines around [`verify_signature.py`](../generic/verify_signature.py).

## 2. Mapping (incoming mapper)

Create the incident fields first (Settings > Objects Setup > Fields); the machine names below are suggestions.

| OAW field | XSOAR incident field | Type | Notes |
| --- | --- | --- | --- |
| `title` | `name` | (system) | Already in the language of the client. |
| `window_start` | `occurred` | (system) | Unix seconds: convert with a transformer (`TimeStampToDate`). |
| `priority` | `severity` | (system) | `1` to High (3), `2` to Medium (2), `3` to Low (1). |
| `detail` | `details` | (system) | Array of lines: join with a line break. Plain text. |
| `id` | `oawalertid` | Short text | The key for everything else: API calls, finding the incident. |
| `delivery` | `oawdelivery` | Short text | To drop repeats. |
| `how` | `oawclosedhow` | Short text | Only in `alert.closed`. |
| `by` | `oawrulechangedby` | Short text | `oaw` or `person`, in `rule.applied` and `rule.withdrawn`. |
| `event` | `oawevent` | Short text | See the table of step 3. |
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

Classify on `event`. A pre-process rule decides before an incident is created: it looks for an open incident with the same `oawalertid`.

| `event` | If there is an open incident | If there is none |
| --- | --- | --- |
| `alert.created` | Drop (a repeat) | Create `OAW Alert`: the outline below |
| `alert.reminder` | Add a war room entry, drop | Create `OAW Alert` |
| `alert.reviewed` | Update `oawverdict`, `oawpaneladvisesagainst` and `details`, drop | Drop |
| `alert.approved` | Set `oawstatus` and `oawruleexpires`, drop | Drop |
| `rule.applied` | Record `by` in a war room entry, drop | Drop |
| `alert.closed` | **Close it**: `how` is `legitimate` or `known_actor` to False Positive, `handled_elsewhere` to Resolved, `rejected` to Other | Drop: it was closed before you heard of it |
| `rule.withdrawn` | **Close it** as Resolved | Drop |
| `rule.expired`, `rule.withdrawal_due`, `alert.expired` | `OAW Rule Expiry`: a task for whoever has to remove the rule | The same |
| `notice` | `OAW Notice`, or drop: for the people who run the server | |
| anything else | Drop, or a default type: new events can be added within schema 1 | |

Delivery is at least once. Map `delivery` to a field `oawdelivery` and drop a request whose value an incident already has: it is the same on every retry.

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
- How the integration builds the incident from a body without the `name` and `rawJson` keys that its reference describes: the mapper above assumes the whole body is available to map from.
- That a `_header:` username works in your version, and that Basic is what your XSOAR 8 expects.
- The names of the transformers, and that `occurred` takes the converted time.
- That a pre-process rule can match on the custom fields at the time it runs.
- Everything under "Calling back": it was written from the API reference and has not been run from XSOAR.
