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
asks for the password again. The token is shown **once**; the server keeps only its SHA-256 hash, so a lost token
cannot be recovered, only replaced. The twelve characters after `oaw_` are the token id, which is what lists and
the audit log show.

A token has a name, an expiry date and a **scope**:

| Scope | What it adds |
| --- | --- |
| `read` (default) | The `GET` routes below |
| `decide` | Also the `POST` routes below: decide, assign, annotate, known actors and deployment windows |

A token **is its owner, with less**:

- Role and clients are read from the owner on every request. Lowering the role, taking a client away or removing
  the user takes effect on the next request; nothing is copied into the token.
- It never administers, even when the owner is an administrator: no users, clients, connections, services, model
  connections or notification channels, and it does not see what only administrators see (the administration
  log, connection details in a brief).
- It cannot change a password or a second factor, sign out sessions, or list, create or revoke tokens. Those
  need a person signed in to the console.
- Every business rule applies unchanged. With dual approval, the token of whoever approved a rule is that same
  person: it cannot be the second one.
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

## Limits

| What | Limit | Answer beyond it |
| --- | --- | --- |
| Requests with one token | 300 a minute | `429`, code `token_rate` |
| Tokens that are not valid, per source address | 5, then each further try waits twice as long as the one before (up to 15 minutes) | `429`, code `too_many_attempts` |
| Tokens in force per user | 20 | `422`, code `token_too_many` |
| `GET /api/report` | 20 an hour per user | `429` |
| Page size (`per_page`) | 500 | `400` |
| Request body | 200 kB, JSON object | `413`, `415`, `400` |

While an address is being slowed down for sending bad tokens, a good token from the same address waits too.
A token that is unknown, expired, revoked or whose owner was removed always gets the same `401`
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
| `403` | Not allowed: `token_not_allowed` (no token can call this route), `token_read_only`, `read_only_tenant` (the owner cannot decide for that client), `admin_required` |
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
| `GET /api/proposals/{id}` | read | One alert: brief, evidence, rule, notes and history |
| `POST /api/proposals/{id}/decide` | decide | Approve, apply, reject, close as legitimate or as handled elsewhere, mark applied or withdrawn |
| `POST /api/proposals/{id}/assign` | decide | Assign the alert to a person, or to nobody with `null` |
| `POST /api/proposals/{id}/note` | decide | Add a note to the alert |
| `POST /api/proposals/{id}/known-actor` | decide | Record who it was as a known actor and close the alert as legitimate traffic |
| `GET /api/tenants/{tenant}/services/{service}/actors` | read | The known actors of a service |
| `POST /api/tenants/{tenant}/services/{service}/actors` | decide | Add a known actor to a service |
| `POST /api/tenants/{tenant}/services/{service}/actors/{actor}/remove` | decide | Remove a known actor |
| `GET /api/tenants/{tenant}/services/{service}/deployments` | read | The open deployment windows of a service |
| `POST /api/tenants/{tenant}/services/{service}/deployments` | decide | Open a deployment window: the service raises no alerts meanwhile |
| `POST /api/tenants/{tenant}/services/{service}/deployments/{deployment}/end` | decide | End a deployment window |
| `GET /api/overview` | read | Per client: pending alerts by priority, services watched and rules in a WAF |
| `GET /api/metrics` | read | Alerts by status and time to decide. Filters: `tenant`, `since` |
| `GET /api/report` | read | CSV of the alerts of a period with who decided. Filters: `tenant`, `since` |
| `GET /api/tenants` | read | The clients the owner sees, with their services and their health |
| `GET /api/audit` | read | The decision log. Filters: `tenant`, `since`, `page`, `per_page` |
<!-- routes:end -->

`GET /api/health` needs no credentials at all and is the one to use for monitoring: without them it answers only `ok` and `watcher`, and with a token or a session it adds the figures and the state of each service ([what each field means](soc.md#monitoring-the-server)).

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
                "headline": "...", "with_rule": true, "can_apply": true, "assignee": null}]}
```

Read one alert, with its brief, evidence, the rule as it would be created, notes and history:

```sh
curl -H "Authorization: Bearer $OAW_TOKEN" "$OAW/api/proposals/1a2b3c4d"
```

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
| `apply` | Approves it and creates it in the WAF, where the service allows it. `reason` required. With dual approval it has to be a different person from the one who approved |
| `reject` | The rule is wrong. `reason` required |
| `legitimate` | It was not an attack. `reason` required |
| `handled_elsewhere` | It was an attack and it was dealt with outside OAW. `reason` required |
| `mark_applied` | The rule was created by hand in the WAF. `reason` required |
| `mark_withdrawn` | A rule created by hand has been removed |

Approve and create the rule, where the owner and the service allow it:

```sh
curl -X POST -H "Authorization: Bearer $OAW_TOKEN" -H "Content-Type: application/json" \
  "$OAW/api/proposals/1a2b3c4d/decide" -d '{"action": "apply", "reason": "Credential stuffing from one network"}'
```

The answer says where it stands: `{"ok": true, "status": "approved", "expires": 1767312000, "applied": true}`.
If the service asks for dual approval and the owner already approved it, the answer is `422` with the code
`apply_by_another_person`.

Close an alert as a known actor: it records who it was, so the same traffic does not raise an alert again until
`expires` (a date, at most 180 days ahead), and closes the alert as legitimate. Give `asn`, `ua` or both:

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

Deployment windows: while one is open (1 to 168 hours) the service raises no alerts, which is what a release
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

The routes above are the ones the console itself uses. There is no versioned prefix yet (`/api/v1` is planned
for 0.11): until then, fields may be added to an answer in any release, and a change that removes or renames one
is listed in the changelog. There is no OpenAPI document yet either; when there is one it will be generated from
the same route table as the list above.

## If a token leaks

Revoke it (console, or `oaw users token-revoke ID`), then look at what it did: every entry it wrote in the
audit log carries `token=<id>`, and `last used` and the source address are in the token list. What it could
reach is bounded by its scope, by its owner's clients, and by the list of routes on this page.
