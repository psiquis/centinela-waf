# The webhook contract (schema 1)

A channel of type `webhook` receives each alert as a JSON object, for a SOAR or an automation tool to act on: Cortex XSOAR, Splunk SOAR, Tines, n8n or a script of your own. This page is the contract. The same thing, for a program, is in [`webhook.schema.json`](webhook.schema.json), and the tests of the project check the bodies that are really sent against both.

Teams and Slack channels are not part of it: they receive a card for people, in the format of each product.

Worked examples, none of them tried against the real product: [Cortex XSOAR](../examples/integrations/xsoar/README.md), [n8n](../examples/integrations/n8n/README.md) and a [script that checks the signature](../examples/integrations/generic/README.md).

## Setting it up

In local mode, in the configuration file:

```toml
[[notifications]]
type = "webhook"
url_env = "SOAR_WEBHOOK"             # environment variable holding the address
signature_env = "SOAR_WEBHOOK_KEY"   # environment variable holding the signing key; optional, recommended
events = ["alert.created", "alert.closed"]  # optional: see "Choosing events"
auth_header = "X-Auth-Token"         # optional: see "Authentication header"
auth_env = "SOAR_WEBHOOK_TOKEN"      # environment variable holding the value of that header
```

In SOC mode, the same block in the server file is a global channel (alerts of every client, and the notices about the server), and each client can have its own from the console, on the client page. There the address and the signing key are typed in the form and kept in `secrets.env`.

The address has to be `https`, with a certificate the server trusts (`ca` names another bundle). Plain `http` needs `allow_http = true`. An address inside a private network has to be in `[network] allowed` in SOC mode. Redirects are not followed.

## The request

```
POST <path and query of the address>
Content-Type: application/json
X-OAW-Delivery: 9b2f…
X-OAW-Date: 1800014400
X-OAW-Signature: sha256=3f1c…
```

The body is UTF-8 JSON, with characters outside ASCII written as they are and not escaped. `X-OAW-Delivery` is always sent and repeats the `delivery` field of the body. `X-OAW-Date` and `X-OAW-Signature` are only sent when the channel has a signing key. Header names are not case sensitive, and are in fact sent as `X-Oaw-Date` and `X-Oaw-Signature`: compare them without regard to case.

## Authentication header

For a receiver that cannot verify the signature (the Generic Webhook of Cortex XSOAR authenticates with Basic or with a header), a channel can send one credential in a header, with or without a signing key.

| Keys of the channel | What is sent |
| --- | --- |
| `auth_header`, `auth_env` | `<auth_header>: <value of the variable>`, as it is. For a bearer token the value is `Bearer …`. |
| `auth_user`, `auth_env` | `Authorization: Basic base64(user:value)`. The value is the password. |

The header name is `Authorization`, `Api-Key` or a name starting with `X-`. Names that route or frame a request, that proxies give a meaning to (`X-Forwarded-…`, `X-Real-IP`, `X-HTTP-Method-Override`, `X-Original-URL`, …) or that belong to this product (`X-OAW-…`) are refused. The value is printable ASCII on one line, up to 4096 characters (a Basic password may use any printable character).

The value is a secret like the address: in SOC mode it is typed in the console, kept in `secrets.env`, never shown again, and asked again whenever the address or the way to connect changes. It is not in the log, in the audit log or in any answer of the API. A header proves only that the sender knows the value, and anyone who reads one request can repeat it: use `https`, and keep the signature on if the receiver can check it.

Any answer with a 2xx status counts as delivered, and its body is not read. Anything else, a redirect included, is a failure.

## Events

Every body carries `schema` (the number `1`) and `event`. Decide on `event` first.

| `event` | Sent when | `status` |
| --- | --- | --- |
| `alert.created` | The first time an alert is told. If a review panel of models is configured, the alert waits for it up to its time limit, so the body already carries `panel` when the panel finished in time. | `pending`; `approved` if somebody approved it before it could be delivered |
| `alert.reminder` | A pending alert is still happening and nobody has decided for `reminder_hours`. Same `id` as the first time. | `pending` |
| `rule.expired` | The term of an approved rule is over. | `expired` |
| `alert.expired` | Nobody decided on the alert and it grew too old: no rule was ever approved. Only sent if the alert had not been delivered before. | `expired` |
| `rule.withdrawal_due` | A rule that somebody marked as added by hand is past its term and still marked as in place. Repeated once a day until it is marked as removed. | `expired` |
| `notice` | Something about the server itself, not about an alert: a service that fails, falls behind or comes back, users, known actors, deployments, sensitive settings. Global channels only. Also the test event of the console, which goes to the channel of a client. | (no such field) |
| `alert.reviewed` (ask for it) | The review panel finished after the alert had already been sent without it: it took longer than it was waited for. | `pending` or `approved` |
| `alert.approved` (ask for it) | A person approved the rule. `expires` says until when. | `approved` |
| `alert.closed` (ask for it) | A person closed the alert: `how` is `legitimate`, `known_actor`, `handled_elsewhere` or `rejected`. It can arrive for an alert you never received, if it was closed before it could be delivered. | `legitimate`, `handled_elsewhere` or `rejected` |
| `rule.applied` (ask for it) | The rule is in the WAF. `by` is `oaw` (the server created it) or `person` (somebody added it by hand and marked it). | `approved` |
| `rule.withdrawn` (ask for it) | The rule is no longer in the WAF. `by` as above. | The status of the alert |

### Choosing events

Each channel has a list, `events`. Without it, a channel gets the first six rows of the table: exactly what every channel got before it could choose. The five marked "ask for it" are sent only to a channel that names them, in the server file or with the checkboxes of the client page. A list replaces the default, it does not add to it. `notice` is for global channels only.

The five events that are asked for describe the alert as it was when the thing happened (`status`, `expires`, `how`, `by`) with the rest of the fields as they are when sent. `rule` is the compiled text in `alert.reviewed`, `alert.approved` and `rule.applied`, and `null` in `alert.closed` and `rule.withdrawn`. No body says which person decided.

**Ignore an `event` you do not know, and fields you do not know.** New events and new fields do not change the schema number. Removing a field, or changing its type or meaning, does.

## Fields of an alert

All of them are always present; "or null" means the key is there with `null`.

| Field | Type | Meaning |
| --- | --- | --- |
| `schema` | integer | `1`. |
| `event` | string | See above. |
| `delivery` | string | Identifies one event on one channel, 32 hexadecimal characters. The same on every retry. |
| `how` | string or null | Only in `alert.closed`. |
| `by` | string or null | Only in `rule.applied` and `rule.withdrawn`. |
| `id` | string | Identifier of the alert, eight hexadecimal characters. The same one in the console, the API and the command line. |
| `tenant` | string | Client the alert belongs to. `local` outside SOC mode. |
| `service` | string | Name of the service. In SOC mode, `tenant/service`. |
| `status` | string | `pending`, `approved` or `expired`; in `alert.closed`, `legitimate`, `handled_elsewhere` or `rejected`. |
| `decision` | string | What the engine concluded: `alert_with_rule`, `alert_without_rule`, `volume_alert` (much more traffic than usual, with nothing to tell it apart) or `window_not_analyzed` (a window that could not be read; nothing is known about it). |
| `priority` | integer | `1` high, `2` normal, `3` low. |
| `window_start` | integer | Start of the analysed window, Unix seconds (UTC). |
| `expires` | integer or null | When the term of an approved rule ends, Unix seconds. `null` until somebody approves it. |
| `title` | string | One line for a person, in the language of the client. |
| `detail` | array of strings | The lines of the message for a person, in that language. Text, not Markdown or HTML. |
| `neutral_rule` | object or null | The proposed rule, vendor independent: a conjunction of at most five of `ja4`, `asn` (integer), `ua` (a token of the User-Agent), `method` and `path` (a prefix). `null` if there is no rule. |
| `waf` | string or null | The WAF the rule was compiled for (`cloudflare`, `aws`, …). `null` without a rule, and in `rule.expired` and `rule.withdrawal_due`. |
| `action` | string or null | Action of the compiled rule (`log`, `managed_challenge`, `block`, …). `null` when `waf` is. |
| `rule` | string or null | The compiled rule, as text to paste into that WAF. `null` when `waf` is. |
| `data` | object | The figures of the engine. See below. |
| `brief` | object | The explanation of the alert: `language`, `source` (who wrote it: `kind` is `engine` when no model did), `verdict`, `confidence`, `headline`, `what_changed`, `evidence`, `innocent_explanations`, `rule_rationale`, `impact`, `before_approving`, `if_ignored`. |
| `panel` | object or null | The review panel of models: `state` (`done`, `running`, `interrupted`), `verdict`, `confidence`, what it concluded and whether it advises against the rule. `null` if no panel read the alert. |
| `deploy_to` | object or null | Where the rule goes: `client`, `domain`, `waf`, `waf_name`, `fields` (zone, policy and the like, as set in the service), `missing`, `rule_name`, `action`, and `order`, `path`, `how`, `effect`, `removal` as `{code, params, message}`. |
| `link` | string or null | Address of the alert in the console. Only in SOC mode with `public_url` set. |

Inside `data`, `brief`, `panel` and `deploy_to` the keys are the ones the console uses. Schema 1 does not freeze them one by one: the key can depend on `decision`, and more can appear. The ones a playbook usually wants from `data`:

| In `data` | Meaning |
| --- | --- |
| `measurements` | `requests`, `clients` (a count), `share_pct` (of the traffic of the window), `pct_4xx`, `pct_5xx`, `pct_probing`, `distinct_paths`, … |
| `signals` | Booleans: `errors`, `many_paths`, `probing`, `sensitive_path`, `no_static_assets`. |
| `shifts` | What changed against the history: `field`, `value`, `before`, `now` (shares between 0 and 1). |
| `coverage`, `collateral`, `collateral_upper` | Share of the excess the rule matches, and share of past traffic it would have matched (measured, and upper bound). Between 0 and 1. |
| `context` | `asns` (number, name, requests), `uas` (tokens and requests), `statuses`, `ips` (how many addresses, never which) and `first_seen`. |
| `reason`, `reason_code`, `reason_params` | Why there is no rule, or why the window was not analysed. |

## Fields of a notice

| Field | Type | Meaning |
| --- | --- | --- |
| `schema` | integer | `1`. |
| `event` | string | `notice`. |
| `delivery` | string | As in an alert. |
| `type` | string | `notice`. From before schema 1; use `event`. |
| `title` | string | `[Open Autonomous WAF] ` and the client, or `server`. |
| `detail` | array of strings | The notice, in English. |

## What the body carries, and what it never does

- **No client address.** An alert holds how many addresses were behind it, not which ones, so none can be in the body.
- **No sample of requested paths.** The console shows the most requested paths of an alert, with identifiers masked; they are taken out of `data.context` before sending. A path does leave in two cases: as a condition of the rule (`neutral_rule.path`, a prefix), and when a volume alert names the sensitive path, as you configured it, that grew.
- **No secret.** Not the address of the channel, the signing key, the authentication value (it goes in its header, not in the body), or any credential of a SIEM, a WAF or a model. `deploy_to.fields` holds identifiers of your WAF (zone, policy, configuration), which are not credentials but do describe your infrastructure.
- **It does carry** JA4 fingerprints, network numbers and names, User-Agent tokens, status codes, counts and shares, the rule, and `link`, which is the address of your console.
- **Text that people or a model wrote.** The note of a known actor, and everything in `brief` and `panel` when a model took part, is free text. Treat it as untrusted: show it as text, never as HTML or Markdown, and never run it.

The first three points are checked by a test against the bodies of a simulated attack; that is a check of that scenario, not a proof for every one.

## Signature

With a signing key, the server computes

```
X-OAW-Signature = "sha256=" + hex( HMAC-SHA256( key, X-OAW-Date + "." + body ) )
```

where `X-OAW-Date` is the time of sending in Unix seconds, as decimal text, and `body` is the bytes of the request body exactly as received. **Verify over the raw bytes**: a body that was parsed and written again is another body, and will not verify. The key is the text you configured, encoded as UTF-8.

Python, standard library:

```python
import hashlib
import hmac
import time


def verify(key: bytes, date: str, signature: str, body: bytes, max_age: int = 300, now: float | None = None) -> bool:
    """True only for a body signed with ``key`` at most ``max_age`` seconds away from this clock."""
    if not key or not (date.isascii() and date.isdigit() and len(date) <= 12):
        return False
    if abs((time.time() if now is None else now) - int(date)) > max_age:
        return False
    expected = "sha256=" + hmac.new(key, date.encode() + b"." + body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected.encode(), signature.encode())
```

JavaScript (Node.js `crypto`; the same function is in the Code node of the n8n example):

```javascript
const crypto = require('crypto');

// key: string or Buffer. rawBody: Buffer with the body as received. now: Unix seconds.
function verify(key, date, signature, rawBody, maxAge = 300, now = Date.now() / 1000) {
  if (!key || !key.length) return false; // no key is not a key
  if (typeof date !== 'string' || !/^[0-9]{1,12}$/.test(date)) return false;
  if (Math.abs(now - Number(date)) > maxAge) return false;
  const mac = crypto.createHmac('sha256', key).update(`${date}.`).update(rawBody).digest('hex');
  const expected = Buffer.from(`sha256=${mac}`);
  const given = Buffer.from(String(signature || ''));
  return expected.length === given.length && crypto.timingSafeEqual(expected, given);
}
```

Both are run by the tests against requests the server really sent.

### Replays

The signature proves who wrote the body and when, not that it is the first time you see it. To keep a captured request from being sent to you again:

- Refuse a request whose `X-OAW-Date` is more than a few minutes from your clock (300 seconds in the examples). Keep both clocks synchronised.
- Within that time, a repeated `X-OAW-Date` and `X-OAW-Signature` pair is a replay: remember the signatures you accepted for as long as you accept their date.
- Use `https`, and a different key for each receiver. To change a key, save the new one in the channel and accept both on your side until the change is done; the server signs with one key only.

A retry is not a replay: the server signs again, with a new date, each time it sends, and `delivery` stays the same.

## Delivery

- **When.** In SOC mode a thread sends what is pending as soon as there is something, and looks again every 10 seconds. In local mode it is sent at the end of each pass (`oaw run`).
- **One attempt per pass,** with a timeout of 10 seconds. No request is repeated within a pass.
- **Retries.** After a first failure the channel is tried again on the next pass. If it fails again the wait doubles each time, from one minute up to one hour, and stays there. Saving the notification settings makes every failing channel be tried again at once.
- **How long.** An alert still to be told (`alert.created`, `alert.reminder`, `alert.expired`, `rule.expired`, `rule.withdrawal_due`) is not given up. The events that are asked for are kept **7 days**: after that they are dropped, and the global channels get a notice saying how many, for which kind of channel.
- **A failing channel holds only its own messages.** The other channels receive theirs, and when the channel answers again it gets what it missed, oldest first.
- **At least once, not exactly once.** A request you received but answered too late, or with an error, is sent again. **Deduplicate on `delivery`** (or the `X-OAW-Delivery` header): remember the values you have processed, for at least 7 days, and answer 2xx to a repeat without acting on it. It is unique per event and per channel, so two channels get different values for the same event. A reminder is a new event with a new value. A message by email carries it as `X-OAW-Delivery` and in `Message-ID`.
- **Order.** Alerts go oldest first, then the events that are asked for, in the order they happened. An alert that could not be delivered is sent with its latest state, before those events.
- **What is not sent.** `alert.created` for an alert closed by a person before delivery, and alerts of a service that is no longer configured. Nothing that happened before the server was upgraded to have these events is sent afterwards.
- **Subscriptions are read when sending.** A channel that stops asking for an event is not sent the ones still waiting; one that starts asking gets what is still waiting to be routed.
- **Where failures show.** In the log, on the client page of the console (which channel fails and why), and in `GET /api/health`, where `ok` turns false and, for whoever asks with a console session, `stuck_notifications` counts what has waited more than 15 minutes.

### Test event

On the client page, an administrator can send a test event to a saved channel. It is a `notice` whose text says it is a test, with its own `delivery`; the page shows the status the receiver answered, or the error. It uses the saved address, credentials and destination rules, is not retried, and is limited to 6 a minute per user.

The copy of the audit log (`[audit] webhook_env`) is signed the same way but is another body, `{"events": [...]}`, without `schema` or `event`. It is not part of this contract.

## Calling back

A playbook that wants to decide on the alert (approve, mark as legitimate, close as handled elsewhere) calls the API of the server: `GET /api/proposals/<id>` and `POST /api/proposals/<id>/decide`. It authenticates with an API token (`Authorization: Bearer oaw_…`) of scope `decide`: see [api.md](api.md). **A token never creates or withdraws a rule in a WAF**: it can approve, and a person creates the rule from the console; it cannot close an alert whose rule the server already created. Note that `GET /api/proposals/<id>` returns more than this body carries (sample paths among it), so the token is to be kept as carefully as the console password. The XSOAR example is written for it.

## Changes

- **Schema 1, additions of the next release.** `delivery`, `how` and `by`, the `X-OAW-Delivery` header, and five values of `event` that a channel has to ask for. Nothing was removed and no field changed type or meaning, so the number stays 1. `status` has three further values, only in `alert.closed`. A receiver that validates bodies against an older copy of the JSON Schema still passes, because objects there are open.
- **Schema 1.** `schema`, `event`, `tenant`, `priority` and `expires` are new. Every field that was sent before is still there with the same meaning, so a receiver written before schema 1 keeps working. A notice keeps `type: "notice"`.
