# The HTTP API

The SOC console talks to the server through `/api/...`. The same routes are open to your own tools (a SOAR, n8n,
a script) with an **API token**. This page is the reference for that: how to authenticate, what a token can and
cannot do, the limits, and one example per route.

Every example assumes two variables:

```sh
export OAW="https://soc.example.com"          # where the console is reached, as given with --name
export OAW_TOKEN="oaw_1a2b3c4d5e6f_..."       # the token, from a secrets store and not from a script
```

The server only answers to the names it was started with (`--name`): a request with any other `Host` gets `403`.

## Two ways to authenticate

| | Session (the console) | API token (integrations) |
| --- | --- | --- |
| How | `POST /api/login`, then the `oaw_soc` cookie | `Authorization: Bearer oaw_...` on every request |
| Lifetime | 12 hours, less if idle | Set when created: 90 days by default, 365 at most |
| `X-OAW: 1` header on writes | Required (it stops other sites from forging requests) | Not needed: a browser never sends a token by itself |
| Can do | Everything the user can | Only the routes below, and never more than its owner |

Send one or the other. A request that carries **both** the session cookie and a bearer token is rejected with
`400` (`two_credentials`) rather than guessing which of the two is acting. An `Authorization` header with any
other scheme (for example `Basic`, added by a proxy in front) is ignored.

## Tokens

Each person creates tokens for themselves in the console: **Change my password → API tokens**. Creating one
asks for the password again and, if you have a second factor, a current code or a recovery code. The token is shown **once**; the server keeps only its SHA-256 hash, so a lost token
cannot be recovered, only replaced. The twelve characters after `oaw_` are the token id, which is what lists and
the audit log show.

A token has a name, an expiry date and a **scope**:

| Scope | What it adds |
| --- | --- |
| `read` (default) | The `GET` routes below |
| `decide` | Also the `POST` routes below: approve, close, assign, annotate, known actors and deployment windows. Never creating or withdrawing a rule in a WAF |

A token **is its owner, with less**:

- Role and clients are read from the owner on every request. Lowering the role, taking a client away or removing
  the user takes effect on the next request; nothing is copied into the token.
- It never administers, even when the owner is an administrator: no users, clients, connections, services, model
  connections or notification channels, and it does not see what only administrators see (the administration
  log, connection details in a brief).
- It cannot change a password or a second factor, sign out sessions, or list, create or revoke tokens. Those
  need a person signed in to the console.
- **It never makes the server call a WAF.** `apply` is refused with `403` `token_cannot_apply`, whatever the
  server and the service allow to people: a token approves, and a person creates the rule from the console. And
  it cannot close (reject, legitimate, handled elsewhere, known actor) an alert whose rule the server created in a
  WAF, because closing it withdraws the rule: `403` `token_cannot_withdraw`. Closing an alert whose rule is not in a
  WAF, or was put there by hand, is allowed.
- What silences alerts is shorter with a token: a known actor for 30 days at most (180 for a person) and a
  deployment window for 24 hours at most (168 for a person).
- Every other business rule applies unchanged. With dual approval, the approval of a token is its owner's: the
  owner cannot then be the second person.
- Creating a `decide` token sends a notice to the notification channels of the server.
- Whatever it writes is recorded in the audit log under its owner's name **with the token id**
  (`token=1a2b3c4d5e6f`), and the alert history says so too.

Tokens stop working when they expire, when they are revoked, when the owner is removed, and when the owner's
password changes or when they turn their second factor on (a token made by someone who knew the old password must not outlive the change). Revoke one
from the console, as an administrator from `GET /api/tokens` and `POST /api/tokens/{id}/revoke`, or from the
command line:

```sh
oaw -c /etc/oaw/oaw.toml users tokens ana          # id, scope, state, expiry, last use
oaw -c /etc/oaw/oaw.toml users token-revoke 1a2b3c4d5e6f
```

Give each integration its own token, with the smallest scope that works, owned by a user who sees only the
clients that integration serves.

### If a token is stolen: the worst case

Whoever has a token has it until it expires or is revoked, from any address, and the second factor of its owner
does not get in the way. For every client its owner serves:

| | A stolen `read` token | A stolen `decide` token |
| --- | --- | --- |
| Read | Everything its owner reads in those clients: alerts with their evidence (sample paths, the query for the SIEM, notes, history with the names of people), known actors, deployment windows, metrics, the decision log, the CSV report, the health of services. **More than a webhook body carries.** Nothing of other clients, no secret, no connection detail, no configuration, no user list, no administration log | The same |
| Create a rule in a WAF | No | **No.** It can approve a rule, which a person then has to create; with dual approval that approval counts as its owner's. It can approve the proposed rule or a narrower one, with the action of the service or one with less impact: never a wider rule, never more impact, and never a rule that reaches a shared egress network |
| Withdraw a rule from a WAF | No | **No.** It cannot close an alert whose rule the server created |
| Blind detection | No | **Yes, within limits.** Close every pending alert whose rule is not in a WAF (as rejected, legitimate or handled elsewhere); add a known actor (an ASN, a User-Agent or both) that raises no alerts for up to 30 days; open a deployment window that silences a service for up to 24 hours, one at a time, again and again. Known actors and deployment windows send a notice to the channels of the server; closing alerts does not |
| Mislead people | No | Write notes, assign alerts, mark a rule as applied or withdrawn by hand when it was not |
| Administer, reach another client, change a password or a factor, make or keep tokens | No | No |

All of it is in the audit log with the token id, which is how to find what to undo. If the analysts of a service
hold `decide` tokens, watch the notices for known actors and deployment windows, and prefer `read` for anything that
only needs to look.

## Limits

| What | Limit | Answer beyond it |
| --- | --- | --- |
| Requests with one token | 300 a minute | `429`, code `token_rate` |
| Tokens that are not valid, per source address | 5, then each further try waits twice as long as the one before (up to 15 minutes) | `429`, code `too_many_attempts` |
| Tokens in force per user | 20 | `422`, code `token_too_many` |
| `GET /api/report` | 20 an hour per user | `429` |
| Page size (`per_page`) | 500 | `400` |
| Request body | 200 kB, JSON object | `413`, `415`, `400` |

Only tokens that are not valid are slowed down: a good token is never made to wait because of bad ones from its
address, so an expired token that keeps polling does not stop its replacement. `GET /api/health` does not look at
a token at all. A token that is unknown, expired, revoked or whose owner was removed always gets the same `401`
(`token_not_valid`): the answer does not say which.

## Errors

Every error is a JSON object with the English text, a stable code and the values the text was built with:

```json
{"error": "this API token can only read: create one that can decide", "code": "token_read_only", "params": {}}
```

| Status | Meaning |
| --- | --- |
| `400` | The request cannot be read (bad JSON, bad filter, cookie and token together) |
| `401` | No valid session or token |
| `403` | Not allowed: `token_not_allowed` (no token can call this route), `token_read_only`, `token_cannot_apply`, `token_cannot_withdraw`, `token_cannot_raise_impact` and `token_cannot_confirm_shared` (see [Tokens](#tokens)), `read_only_tenant` (the owner cannot decide for that client), `admin_required` |
| `404` | It does not exist, or it belongs to a client the owner does not see: the two are not told apart |
| `422` | Understood and refused: a missing reason, dual approval, a rule that cannot be created... The `code` says which |
| `429` | A limit above |
| `502` | A WAF or log source answered with an error |

Match on `code`, not on the text.

## Routes a token can call

This table is written from the route table of the server by `tools/api_reference.py`, and a test fails if it
falls behind. Any route that is not here cannot be called with a token.

<!-- routes:begin (written by tools/api_reference.py) -->
| Route | Token scope | What it does |
| --- | --- | --- |
| `GET /api/session` | read | Who the token is: owner, role, scope and the clients it sees |
| `GET /api/queue` | read | The alert queue. Filters: `status`, `priority`, `tenant`, `assignee`, `order`, `page`, `per_page` |
| `GET /api/proposals/{id}` | read | One alert: brief, evidence, rule, notes and history, what can be chosen when approving (`choices`) and how similar alerts of the client ended (`similar`) |
| `GET /api/proposals/{id}/preview` | read | The rule as it would be approved with `alternative` and `waf_action`: compiled, with its effect and what approving asks for. Changes nothing |
| `POST /api/proposals/{id}/decide` | decide | Approve, reject, close as legitimate or as handled elsewhere, mark applied or withdrawn by hand. Never `apply`. Approving takes `alternative`, `waf_action` and `confirm_shared_network`, all optional |
| `POST /api/proposals/{id}/assign` | decide | Assign the alert to a person, or to nobody with `null` |
| `POST /api/proposals/{id}/note` | decide | Add a note to the alert |
| `POST /api/proposals/{id}/known-actor` | decide | Record who it was as a known actor (30 days at most) and close the alert as legitimate traffic |
| `GET /api/tenants/{tenant}/services/{service}/actors` | read | The known actors of a service |
| `POST /api/tenants/{tenant}/services/{service}/actors` | decide | Add a known actor to a service, for 30 days at most |
| `POST /api/tenants/{tenant}/services/{service}/actors/{actor}/remove` | decide | Remove a known actor |
| `GET /api/tenants/{tenant}/services/{service}/deployments` | read | The open deployment windows of a service |
| `POST /api/tenants/{tenant}/services/{service}/deployments` | decide | Open a deployment window of 24 hours at most: the service raises no alerts meanwhile |
| `POST /api/tenants/{tenant}/services/{service}/deployments/{deployment}/end` | decide | End a deployment window |
| `GET /api/overview` | read | Per client: pending alerts by priority, services watched and rules in a WAF |
| `GET /api/metrics` | read | Alerts by status and time to decide. Filters: `tenant`, `since` |
| `GET /api/report` | read | CSV of the alerts of a period with who decided. Filters: `tenant`, `since` |
| `GET /api/tenants` | read | The clients the owner sees, with their services and their health |
| `GET /api/audit` | read | The decision log. Filters: `tenant`, `since`, `page`, `per_page` |
<!-- routes:end -->

`GET /api/health` needs no credentials at all and is the one to use for monitoring: it answers only `ok` and `watcher`, whatever `Authorization` header comes with the request, and a console session adds the figures and the state of each service ([what each field means](soc.md#monitoring-the-server)).

### Reading

Check the token and see who it is:

```sh
curl -H "Authorization: Bearer $OAW_TOKEN" "$OAW/api/session"
```

List the queue. `status` is one of `pending`, `approved`, `rejected`, `expired`, `legitimate`,
`handled_elsewhere`; `order` is `priority` (default), `recent` or `age`:

```sh
curl -H "Authorization: Bearer $OAW_TOKEN" "$OAW/api/queue?status=pending&tenant=acme&per_page=50"
```

```json
{"total": 1, "page": 1, "per_page": 50, "pending_count": 1,
 "proposals": [{"id": "1a2b3c4d", "tenant": "acme", "service": "acme/shop", "status": "pending", "priority": 1,
                "headline": "...", "with_rule": true, "can_apply": false, "assignee": null}]}
```

`can_apply` is always `false` for a token: it says whether whoever asks could create the rule now, and a token
never can.

Read one alert, with its brief, evidence, the rule as it would be created, notes and history:

```sh
curl -H "Authorization: Bearer $OAW_TOKEN" "$OAW/api/proposals/1a2b3c4d"
```

The alert also says what can be chosen when approving it and what was decided before:

| Field | What it holds |
| --- | --- |
| `choices.alternatives` | The rules the engine measured for this alert, the proposed one first (`index` 0). Each has `kind` (`proposed`, `narrower`, `wider`), the neutral `rule`, `coverage_pct` (of the attack), `collateral_pct_max` and `past_traffic_matched_pct` (of the traffic before it; `null` when not measured), and `selectable` with `not_selectable_reason_code` when it is not. An alert raised before the engine stored them has one entry |
| `choices.actions` | The actions of the WAF of the service, the one with least impact first: `name`, `effect`, `visible`, `blocks`, `default` (the one set for the service) and `selectable` |
| `choices.recommendation` | `{"level": "observe" \| "challenge" \| "block", "reasons": [codes]}`, or `null` when the engine stored none. `choices.recommended_action` is the action of that level, if the WAF has one. It is advice: nothing is preselected |
| `choices.shared_network` | `null`, or the shared egress network the rule reaches: `asn`, `name`, `matched_pct` (what the rule would have matched of what that network sent before; `null` when not measured) and `confirmation_required` |
| `choices.chosen` | What is in force: `alternative`, `kind`, `action`, `shared_network_confirmed` |
| `similar` | Up to five earlier alerts of the same client that are no longer pending: `similarity` (`same_pattern`, `same_campaign`, `same_rule`), `status`, `rule`, `in_waf` and the last `decision` with its user, date and reason |

See the rule exactly as it would be approved with another choice. Nothing changes:

```sh
curl -H "Authorization: Bearer $OAW_TOKEN" "$OAW/api/proposals/1a2b3c4d/preview?alternative=1&waf_action=log"
```

It answers with `rule` (compiled for the WAF of the service), `deploy_to`, `coverage_pct`, `collateral_pct_max`,
`needs_second_person`, `shared_network` and `chosen`; `400` with a code if that choice cannot be made.

The rest of what can be read:

```sh
curl -H "Authorization: Bearer $OAW_TOKEN" "$OAW/api/overview"
curl -H "Authorization: Bearer $OAW_TOKEN" "$OAW/api/tenants"
curl -H "Authorization: Bearer $OAW_TOKEN" "$OAW/api/metrics?tenant=acme&since=1767225600"
curl -H "Authorization: Bearer $OAW_TOKEN" "$OAW/api/audit?tenant=acme&page=1"
curl -H "Authorization: Bearer $OAW_TOKEN" "$OAW/api/report?since=1767225600" -o alerts.csv
curl -H "Authorization: Bearer $OAW_TOKEN" "$OAW/api/tenants/acme/services/shop/actors"
curl -H "Authorization: Bearer $OAW_TOKEN" "$OAW/api/tenants/acme/services/shop/deployments"
```

### Deciding (scope `decide`)

Writes are `POST` with a JSON object and `Content-Type: application/json`.

Close an alert as legitimate traffic. `reason` is required to reject or close; `ticket` is optional and is kept
with the decision:

```sh
curl -X POST -H "Authorization: Bearer $OAW_TOKEN" -H "Content-Type: application/json" \
  "$OAW/api/proposals/1a2b3c4d/decide" -d '{"action": "legitimate", "reason": "Our own load test", "ticket": "INC-42"}'
```

`action` is one of:

| Action | Effect |
| --- | --- |
| `approve` | Approves the rule without creating it. `reason` required |
| `apply` | **Not with a token** (`403` `token_cannot_apply`). From the console it approves the rule and creates it in the WAF, where the service allows it |
| `reject` | The rule is wrong. `reason` required |
| `legitimate` | It was not an attack. `reason` required |
| `handled_elsewhere` | It was an attack and it was dealt with outside OAW. `reason` required |
| `mark_applied` | The rule was created by hand in the WAF |
| `mark_withdrawn` | A rule created by hand has been removed |
| `withdraw` | **Not with a token** (`403` `token_cannot_withdraw`). Takes a rule OAW created out of the WAF now and ends the approval (the alert becomes `expired` and can still be closed). `reason` required |

Approve a rule. The decision is recorded, and a person creates the rule from the console (or by hand in the WAF);
a token never does. Three optional fields go with `approve` (and with `apply` from the console), and only with
an alert that is pending:

| Field | Meaning |
| --- | --- |
| `alternative` | Position of the rule in `choices.alternatives`. Default `0`, the proposed rule. Never the text of a rule: only what the engine measured and stored can be approved |
| `waf_action` | Name of one of `choices.actions`. Default: the action set for the service. One that blocks needs `allow_block` on the service (`422` `block_needs_permission`) |
| `confirm_shared_network` | `true` to approve a rule whose `choices.shared_network` is not `null`. Without it the answer is `422` `shared_network_unconfirmed` (or `..._unknown` when the share was not measured), with `asn`, `name` and `pct` in `params`. **A token cannot confirm**: `403` `token_cannot_confirm_shared` |

With a token, `alternative` may name a `narrower` rule and `waf_action` an action that comes before the default in
`choices.actions`; a wider rule or an action with more impact is `403` `token_cannot_raise_impact`. What was
chosen is stored with the approval (`choice` in the history entry) and from then on it is the rule of the alert.

```sh
curl -X POST -H "Authorization: Bearer $OAW_TOKEN" -H "Content-Type: application/json" \
  "$OAW/api/proposals/1a2b3c4d/decide" -d '{"action": "approve", "reason": "Credential stuffing from one network"}'
```

The answer says where it stands: `{"ok": true, "status": "approved", "expires": 1767312000, "applied": false}`.
`reject`, `legitimate` and `handled_elsewhere` are refused with `403` `token_cannot_withdraw` when the rule of the
alert is in a WAF because the server created it.

Close an alert as a known actor: it records who it was, so the same traffic does not raise an alert again until
`expires` (a date, at most 30 days ahead with a token), and closes the alert as legitimate. Give `asn`, `ua` or both:

```sh
curl -X POST -H "Authorization: Bearer $OAW_TOKEN" -H "Content-Type: application/json" \
  "$OAW/api/proposals/1a2b3c4d/known-actor" -d '{"asn": 64500, "note": "Audit scanner (INC-42)", "expires": "2027-03-31"}'
```

Add a note, and assign the alert (`null` leaves it unassigned):

```sh
curl -X POST -H "Authorization: Bearer $OAW_TOKEN" -H "Content-Type: application/json" \
  "$OAW/api/proposals/1a2b3c4d/note" -d '{"text": "Ticket INC-42 opened in ServiceNow"}'
curl -X POST -H "Authorization: Bearer $OAW_TOKEN" -H "Content-Type: application/json" \
  "$OAW/api/proposals/1a2b3c4d/assign" -d '{"user": "ana"}'
```

Known actors of a service, without an alert:

```sh
curl -X POST -H "Authorization: Bearer $OAW_TOKEN" -H "Content-Type: application/json" \
  "$OAW/api/tenants/acme/services/shop/actors" -d '{"ua": "PartnerMonitor/", "note": "Uptime partner", "expires": "2027-03-31"}'
curl -X POST -H "Authorization: Bearer $OAW_TOKEN" -H "Content-Type: application/json" \
  "$OAW/api/tenants/acme/services/shop/actors/9f8e7d6c/remove" -d '{}'
```

Deployment windows: while one is open (1 to 24 hours with a token) the service raises no alerts, which is what a release
pipeline wants around a deploy:

```sh
curl -X POST -H "Authorization: Bearer $OAW_TOKEN" -H "Content-Type: application/json" \
  "$OAW/api/tenants/acme/services/shop/deployments" -d '{"hours": 2, "reason": "Release 4.2"}'
curl -X POST -H "Authorization: Bearer $OAW_TOKEN" -H "Content-Type: application/json" \
  "$OAW/api/tenants/acme/services/shop/deployments/7/end" -d '{}'
```

## A SOAR in three calls

A webhook notification arrives with the alert id. The playbook reads the alert, decides it is the scanner of an
authorised audit, and closes it:

```sh
curl -H "Authorization: Bearer $OAW_TOKEN" "$OAW/api/proposals/1a2b3c4d"
curl -X POST -H "Authorization: Bearer $OAW_TOKEN" -H "Content-Type: application/json" \
  "$OAW/api/proposals/1a2b3c4d/note" -d '{"text": "Matched the audit window of INC-42"}'
curl -X POST -H "Authorization: Bearer $OAW_TOKEN" -H "Content-Type: application/json" \
  "$OAW/api/proposals/1a2b3c4d/known-actor" -d '{"asn": 64500, "note": "Audit scanner (INC-42)", "expires": "2027-03-31"}'
```

## Stability

The routes above are the ones the console itself uses. There is no versioned prefix yet (`/api/v1` is planned,
see the [roadmap](../ROADMAP.md)): until then, fields may be added to an answer in any release, and a change that removes or renames one
is listed in the changelog. There is no OpenAPI document yet either; when there is one it will be generated from
the same route table as the list above.

## If a token leaks

Revoke it (console, or `oaw users token-revoke ID`), then look at what it did: every entry it wrote in the
audit log carries `token=<id>`, and `last used` and the source address are in the token list. What it could
reach is bounded by its scope, by its owner's clients, and by the list of routes on this page.
