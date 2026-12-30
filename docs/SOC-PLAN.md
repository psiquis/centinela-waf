# Plan for 0.3: Centinela for a multi-tenant SOC

A historical design document. It is translated from Spanish, and names of files, commands, keys and routes are given as they are since 0.5.0.

## Status (version 0.3.0)

Packages 1 to 4 done. Changes over what was planned:

- The schema is 4, not 3: it completes the schema 3 databases created halfway through development.
- Retention (`retention_days`) was added; it was not in the plan.
- `POST /api/my-password` was added.

Not done or not verified:

- The "Final review" with four independent reviewers.
- Starting the composition of `compose.yaml` and validating the `Caddyfile`.
- Trying the server with a real SIEM or WAF.
- What is in "What is left out on purpose", at the end of this document.

Starting point: version 0.2, a single user, a single inventory in `centinela.toml`, panel on 127.0.0.1 and direct connection with Cloudflare only. This plan turns it into a tool that a SOC can use for several tenants, with several analysts and with any combination of the supported WAFs and SIEMs.

## Design decisions (not discussed during execution)

1. **Two modes.** Local mode stays the same (`centinela panel`, TOML, no users). SOC mode is new (`centinela server`) and keeps the inventory in the database.
2. **Composite service identifier.** In SOC mode a service is identified as `tenant/service`. That text goes in the `service` column of the existing tables, so neither the engine nor the baseline changes. In local mode the implicit tenant is `local` and the identifier is still the bare name.
3. **Secrets do not go into the database.** They stay in `secrets.env` (permissions 600) or in environment variables. The database only stores the name of the variable. The panel never returns a secret.
4. **Writing to the WAF: Cloudflare only.** For AWS, Azure, Akamai and F5 the rule is handed over (copy, download or webhook towards the change manager of the tenant). No direct writing is added that cannot be tested against the real product. An `Applier` interface is left for whoever wants to add it.
5. **No new dependencies.** Standard library and numpy only. Passwords with `hashlib.scrypt`.
6. **Isolation between tenants by default.** Every API query is filtered by the tenants of the user. What they cannot see answers 404, not 403.
7. **Project style.** `mypy --strict`, `ruff` with the existing configuration, lines of 120, short functions, no comments that repeat the code. No `innerHTML` in the panel.

## Package 1. Core: inventory, users and store

Files: `store.py`, `config.py`, `service.py`, `cli.py`, new `inventory.py` and `auth.py`, new tests `tests/test_inventory.py` and `tests/test_auth.py`.

### 1.1 Schema 3 (migration from 1 and 2 without loss)

```
tenants     (id TEXT PK, name TEXT, contact TEXT, active INTEGER, use_llm INTEGER, notifications TEXT JSON, created INTEGER)
connections (tenant TEXT, id TEXT, type TEXT, data TEXT JSON, secret_env TEXT, PRIMARY KEY (tenant, id))
services    (tenant TEXT, id TEXT, config TEXT JSON, active INTEGER, created INTEGER, PRIMARY KEY (tenant, id))
users       (name TEXT PK, password_hash TEXT, role TEXT, tenants TEXT JSON, active INTEGER, created INTEGER, failures INTEGER, locked_until INTEGER)
sessions    (token_hash TEXT PK, user TEXT, created INTEGER, expires INTEGER)
notes       (id INTEGER PK AUTOINCREMENT, proposal TEXT, date INTEGER, user TEXT, text TEXT)
proposals + columns: tenant TEXT NOT NULL DEFAULT 'local', assignee TEXT, priority INTEGER NOT NULL DEFAULT 2
index proposals (tenant, status)
```

- `tenants.id` and `services.id`: `[a-z0-9][a-z0-9-]{0,39}`. The tenant `local` is reserved.
- The migration fills `proposals.tenant` with `local`.
- `Store.proposals()` accepts `tenants: Iterable[str] | None` and `status`; `proposal(pid, tenants=None)` raises the same "does not exist" error if the tenant is not allowed.

### 1.2 `inventory.py`

- Additions, changes and logical removals of tenants, connections and services on `Store`, with validation. A service is validated with the existing function of `config`, so a saved service is always a service that starts.
- `soc_config(base: Config, store) -> Config`: returns a `Config` whose `services` is `{"tenant/service": Service}` with active tenants and services only. `Service` gains the fields `tenant: str = "local"`, `waf_secret_env: str = ""` and `use_llm: bool = True`.
- Name of the secret variables: `CENT_<TENANT>_<CONNECTION>` in upper case, with `_` instead of `-`. A single function computes it.
- Writing a secret: atomic rewrite with permissions 600, without touching the other lines.
- Deleting a tenant is a logical removal (`active = 0`): neither history nor audit log is deleted.

### 1.3 `auth.py`

- Adding a user, changing the password, deactivating. Minimum password of 12 characters. Stored format: `scrypt$n$r$p$salt_hex$hash_hex` with n=2**15, r=8, p=1.
- Login returns a token or nothing: constant-time comparison, also when the user does not exist (a filler hash is computed). 5 failures lock for 15 minutes. The token is `secrets.token_urlsafe(32)` and the database only holds its SHA-256. 12-hour session.
- Reading a session, logging out, cleaning expired sessions.
- Roles: `admin` (everything, all tenants), `analyst` (sees and decides in their tenants), `read-only` (only sees their tenants). A single method of `User` decides.
- Every decision stays in `audit` with the real user name, not with free text.

### 1.4 `service.py` and priority

- `Centinela` works the same with the SOC mode `Config`. The Cloudflare token is resolved per service (`waf_secret_env`) and, if missing, by the global one of `[cloudflare]`.
- The notifications of a proposal go to the global channels and to those of the tenant.
- If `use_llm` of the tenant is false, the model is not called for that tenant.
- Priority when the proposal is created: 1 (high) if there is a rule and the verdict is not benign, or if there is a sensitive path signal; 3 (low) if there is no rule and the verdict is `unsure` or there is no model; 2 otherwise.
- A failure in one service does not stop the others (already so in the cycle; add a test with two tenants).

### 1.5 CLI

```
centinela tenants [add ID --name N | remove ID | list]
centinela users [add NAME --role R --tenants a,b | password NAME | remove NAME | list]   (the password is asked with getpass)
centinela backup DESTINATION            (hot copy with the SQLite backup API)
centinela export --since DATE [--tenant ID]   (proposals and decisions as JSON lines, to take them to the SIEM)
```

The existing commands accept `tenant/service` identifiers in SOC mode.

### Acceptance criteria of package 1

- A version 2 database with proposals opens, migrates and keeps everything.
- Isolation test in the store: with `tenants=["a"]` nothing of `b` appears or can be read.
- Access tests: short password rejected, lock after 5 failures, expired session, token not stored in clear text, non-existent user takes the same time.
- `ruff check`, `ruff format --check`, `mypy` and `pytest` green, without going below 88% coverage.

## Package 2. Server and API

Files: new `server.py`, `panel.py` (local mode is kept), `cli.py`, tests `tests/test_server.py`.

- `centinela server --listen 127.0.0.1:8765 [--cert F --key F] [--name soc.example.com] [--behind-proxy] [--demo]`.
  - If the address is not loopback, it requires `--cert` and `--key`, or `--behind-proxy` explicitly. Without that, it does not start and explains why.
  - `Host` header validated against the allowed names. Cookie `HttpOnly; SameSite=Strict; Path=/` and `Secure` when there is TLS or a proxy. Every request that changes something requires the `X-Centinela: 1` header. CSP with nonce as now. Maximum body of 200 kB.
- Background work: a thread that runs the cycle over the inventory of the database and reloads it when it changes. The history of a new service is loaded in that thread, not in the request.
- API (JSON). In brackets, who may:

```
POST /api/login {user, password}             (anyone; identical answer for a wrong user or password)
POST /api/logout                             (session)
GET  /api/session                            (session) user, role, visible tenants
GET  /api/queue?tenant=&status=&priority=    (session) visible proposals, ordered by priority and date
GET  /api/proposals/ID                       (session) detail, compiled rule, notes and history
POST /api/proposals/ID/decide {action, reason}   (analyst, admin) approve | apply | reject
POST /api/proposals/ID/assign {user|null}        (analyst, admin)
POST /api/proposals/ID/note {text}               (analyst, admin)
GET  /api/tenants                            (session) only the visible ones, with the health of each service
POST /api/tenants {id, name, contact, use_llm, notifications}       (admin)
POST /api/tenants/ID {…changes, active}                             (admin)
GET  /api/tenants/ID/connections             (admin)   never returns secrets, only whether they are set
POST /api/tenants/ID/connections {id, type, data, secret}           (admin)
POST /api/tenants/ID/connections/CID/test                           (admin) reads the last window and counts
POST /api/tenants/ID/zones {connection}                             (admin) Cloudflare domains
POST /api/tenants/ID/services {id, waf, connection, …}              (admin) validated with config
POST /api/tenants/ID/services/SID {…changes, active}                (admin)
GET  /api/users, POST /api/users, POST /api/users/NAME  (admin)
GET  /api/audit?tenant=&since=               (session, filtered by visible tenants)
GET  /api/health                             (no session) only {ok, max_lag_minutes}
```

- Connection URLs are validated. Since the server makes requests to addresses typed by an administrator, only an `admin` can create connections.
- `--demo`: starts with the simulated account, two tenants (`acme` with shop.example and customers.example on Cloudflare, `globex` with blog.example on AWS) and three example users whose passwords are generated on startup and written to the console.

### Acceptance criteria of package 2

- Tests with a real server on a free port: without a session everything gives 401 except login and health; an analyst of `acme` receives 404 on any resource of `globex` (queue, proposal, deciding, audit); `read-only` cannot decide; an analyst cannot register anything; the connections response does not contain the secret; startup rejected on `0.0.0.0` without TLS or `--behind-proxy`; foreign `Host` rejected.
- Full walkthrough in demo: log in, see the queue with alerts of the two tenants, approve and apply in the Cloudflare one, and check that in the AWS one only copying is offered.

## Package 3. SOC panel

File: new `soc.html` (the current `panel.html` stays for local mode). Same visual language and same rules: a single file, no external resources, no `innerHTML`, usable with the keyboard, readable on a phone and in dark mode.

- **Login.** User and password.
- **Queue** (main screen). Table of alerts of all visible tenants: priority, client, service, WAF, time, times seen, with or without rule, verdict, assignee. Filters by client, status and priority. Shortcuts: `j`/`k` to move, `Enter` to open.
- **Detail.** What the local panel already shows (evidence, explanation, rule, warnings) plus notes, history, "take it" and the actions. The button to create in the WAF only appears if the service is Cloudflare and has it enabled; otherwise, copy and download the rule.
- **Clients** (admin sees registration; the rest, health only). Page of the client with its services and the status of each. Step-by-step wizard: client details, connection (type, address and secret, with a test button), service (WAF, domain or zone, sensitive paths, window) and notifications of the client.
- **Users** (admin). Adding, role, clients and removal.
- **Audit log.** Who did what and when, filterable by client.

### Acceptance criteria of package 3

- Walkthrough with Playwright in `--demo`: log in as admin, register a new client with an Akamai service and a Cloudflare one, log in as analyst, filter the queue, take an alert, add a note, approve and log out. No errors in the browser console and no overflow at 390 px wide.

## Package 4. Documentation and packaging

- README: "SOC mode" section with the setup, the table of roles and which WAFs have direct writing. `SECURITY.md`: threat model of the server. `CHANGELOG.md`: 0.3.0. `docs/soc.md`: operation (backups, retention, upgrades, reverse proxy with TLS, known limits).
- `compose.yaml` with the `server` service behind an example proxy. Version 0.3.0.

## What is left out on purpose

- Direct writing in AWS, Azure, Akamai and F5.
- Single sign-on (SAML or OIDC). The server can sit behind a proxy that does it, but the users are still those of Centinela.
- High availability. It is one process with SQLite: good for one SOC, not for several nodes.
- Excluding from the baseline the traffic of alerts without a rule (a limitation already documented).

## Final review

Four independent reviewers who have not seen the development: application security, SOC operation, code quality, and design and interaction. Each delivers findings with severity and how to reproduce them. Everything serious is fixed before the version is considered good.
