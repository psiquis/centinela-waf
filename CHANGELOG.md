# Changelog

## 0.6.0

The console is reworked for a team that looks after several clients, and every proposal says where to apply it. Detection does not change. No migration: same database and configuration.

### Deployment target

- Each service has an optional `target` per WAF (Cloudflare zone name; AWS web ACL, scope, region and ARN; Azure subscription or resource group and policy; Akamai security configuration and policy; F5 XC tenant, namespace and load balancer), checked on save and editable in the console.
- Every proposal carries a "Deploy to" block with client, domain, WAF, those fields, what is missing, a console path (guidance), who creates it, the initial action and its effect, and when to remove it: in the API (code and parameters), both pages, `centinela show`, Teams, Slack, webhook and the CSV report (six new columns at the end).
- One account of who removes a rule and when, the same everywhere.

### Console and panel

- English and Spanish, chosen in the header, kept per browser, or with `?lang=es`.
- Client switcher with pending counts, kept in the address, and an overview of all clients (`GET /api/overview`).
- Alert page: decision, verdict, coverage and collateral first; rule below. Queue with one line per alert and a "What changed" column; cards on a phone.
- Visible warning when data stops arriving, unsaved-changes warning, drafts of note and reason kept, errors next to their field, focus kept.
- A connection is tested on saving and shows Verified, Not verified or Failing.
- Local panel: confirmation before creating a rule, a reason is required to reject, no browser prompts.

### Static demo

- `docs/demo/index.html`, built by `tools/build_static_demo.py`: the console in one file with sample data and no server.

### Changes to check

- `POST` decisions from the local panel without a reason for a rejection are refused.
- Webhook notifications carry a new `deploy_to` field.

### Fixed

- Notifications and `show` could print a percentage followed by a second percent sign.

## 0.5.0

Everything is now in English: code, commands, configuration, API, database, pages and documentation. The behavior does not change.

### Breaking change

No Spanish aliases are kept. To upgrade from 0.4.0:

1. Make a backup of the database, the configuration and `secretos.env`.
2. Run `centinela migrate-config centinela.toml` (or your configuration file). It converts the keys and values, keeps the original with the `.0.4.bak` suffix and renames `secretos.env` to `secrets.env`.
3. Start the new version. The database moves to schema 7 on its own. An earlier version cannot open it.
4. Update scripts, monitoring and integrations that use commands, options, API routes and fields, or Compose service and volume names.

- Commands and options are renamed (`servidor` is `server`, `usuarios alta --rol` is `users add --role`, and so on).
- TOML keys, API routes and JSON fields, stored statuses and role names are renamed. The roles are `admin`, `analyst` and `read-only`.
- The environment variable of the SIEM secret written by the local panel is now `SIEM_SECRET`.
- The starting queries and field templates use English field names. A converted configuration keeps the mapping to the names your logs already use.
- The Compose services are `centinela`, `server` and `proxy`, and the volumes `data` and `soc-data`: a new volume starts empty.
- The prompts sent to the model are in English. Their results have not been measured again.

### Also

- The texts of both web pages are gathered in one message table per page, ready for more languages.
- The server sends its visible texts as a code with parameters, besides the English sentence.
- `centinela migrate-config` is new.
- `docs/PLAN-SOC.md` is now `docs/SOC-PLAN.md`. The Spanish README is in `docs/README.es.md`.
- The screenshots still show the Spanish interface of 0.4.0.

## 0.4.0

Second round of the audit: false positives, attacks that went unseen, SOC operation and structure.

### To know when upgrading

- The database moves to schema 6 and migrates on its own from any earlier one. An earlier version cannot open it.
- There is a new alert, "unusual volume", which never carries a rule.
- The server watches up to four services at once (`workers`, 1 to 16).
- Alerts store sample paths (masked), networks and tools of the traffic that caused them.
- Closing an alert through the API as `legitimate` or `handled_elsewhere` requires a reason. `reject` still works.

(Names are given as they are since 0.5.0, here and below.)

### Detection

- Requests the WAF had already stopped count neither as traffic nor as errors. 5xx are counted apart, with a warning if the origin is down.
- Known actors per service (ASN, User-Agent or both, with expiry): they are left out of the analysis and no rule touches them.
- Volume alert: requests or failures of a sensitive path, or the total, far above the same time on other days.
- URL-encoded User-Agents are decoded. If fields are missing from the logs, they are named.
- `centinela evaluate` adds four legitimate cases with errors and five stealthy attacks, with and without known actors.

### Operation

- New closing statuses: legitimate traffic and attack handled elsewhere. Rules added by hand can be marked as added and as removed.
- Context in every alert, a ready query for the SIEM and a note of the same fingerprint in other services.
- Announced deployments, metrics and a CSV report per tenant. A queue that can be sorted and filtered by assignment, a "Summary" screen and exceptions from the service form.
- The audit log records logins, logouts and downloads, and can be forwarded by syslog or signed webhook (`[audit]`).
- Commands `approve`, `reject`, `legitimate`, `handled-elsewhere`, `mark-applied` and `mark-withdrawn`.
- Field templates for Akamai, AWS ALB, CloudFront, Azure Front Door and F5 XC. Only the Cloudflare one is verified.

### Under the hood

- Hourly aggregates for the baseline and history loading by ranges (files, OpenSearch, and Splunk with `{step}`).
- One HTTP server for the panel and the SOC, one decision path, and registries of sources, WAFs and appliers.
- CI builds the wheel, installs it clean and starts the demo. Versions pinned in `constraints.txt`.

## 0.3.1

Fixes from the audit of 0.3.0 (first round: safety of the cycle, engine and server).

### Something has to be done when upgrading

- Creating rules in the WAF requires `allow_apply` in each service. Without it, as in every 0.3.0 configuration, none is created.
- The default action is `log` in Cloudflare and `NEXT_POLICY` in F5. Actions that visitors notice require `allow_visitor_impact`, and blocking ones, `allow_block`.
- `waf_options` only accepts keys and values from a closed list.
- Internal addresses entered from the web are blocked except those in `[network] allowed`. Proxies from the environment are ignored unless `use_proxy` is set.
- The database moves to schema 5 and migrates on its own. An earlier version cannot open it.
- scrypt goes up to n=131072 (about 128 MB per computation). Passwords are rehashed at login.

### Engine

- Coverage is measured over the total excess of the window, and up to three rules may be proposed.
- Exceptions also protect the excepted traffic of the window. Collateral is also checked on each half of the history.
- With 14 days of baseline or more it also compares with the same day of the week.
- Without an IP address it does not assume a single client. Records without path or method are invalid.
- If the way paths or User-Agents are grouped changes, the differing field is not used until the history is reloaded.
- Less memory with high cardinality, and no limit of rules in the baseline query.

### Cycle, WAF and watcher

- A failure in one service or channel does not stop the others. Deliveries run in their own thread, with growing waits.
- The creation of a rule is written down before calling Cloudflare, reconciled if the answer is lost, and failed withdrawals are visible and retried.
- An expired rule does not silence an attack that returns. Pending alerts that go on are reminded.
- A window that always fails is taken as unreadable and notified. The history is retried without limit.
- Each service purges its own history. Maximum time per service in each pass.
- Long stop: the gap is loaded as history on startup.

### Security and server

- Dual approval when the action affects visitors. The audit log and the rule say who approved and who applied.
- The attempt limit only counts failures. Sessions expire on inactivity. A new password has to be different.
- Response size limits, pagination of queue and audit log, caps on notes and connections, and a deadline per request.
- `/api/health` reports services, notifications and pending rules, and answers 503 if the watcher does not advance.
- The error text of remote servers goes to the log, not to the interface.
- `compose.yaml`: internal network with the proxy, stop grace period and pinned image versions.

## 0.3.0

SOC mode: one server for several tenants and analysts. Local mode works as before, except for retention.

- Tenants, connections and services in the database. Secrets stay outside, in `secrets.env` or in the environment.
- Users with a role (administrator, analyst, read-only) and isolation per tenant. Passwords with scrypt, lock after five failures and an attempt limit per address.
- `centinela server` command with API, background watching and `--demo` mode.
- SOC web panel: queue with priority, filters and search, detail with notes and assignment, tenants and their status, users, audit log and password change. The detail refreshes on its own and tells if another person has acted.
- Notifications and Cloudflare token per tenant, with retry channel by channel. A tenant can be kept out of the model.
- `tenants`, `users`, `backup` and `export` commands.
- Rejecting through the API requires a reason, and the errors of the interface use no internal field names.
- New retention, `retention_days` (400 by default). **In local mode too:** alerts without activity in that time are deleted, with their history.
- The database moves to schema 4 and migrates on its own from any earlier one. An earlier version cannot open it.
- Fixed the "database is locked" failure when opening a newly created database from two places at once.
- `compose.yaml` with the server behind an example proxy.

## 0.2.0

- Local panel with a wizard: you choose WAF, domains, log source and model.
- Connection with Cloudflare: list of domains, traffic from its analytics and, if enabled, creation and withdrawal of the approved rule.
- Debate between two analysts and a judge, with the option of mixing a local model and Claude.
- Fixes from a week of real traffic: the site's own 429 no longer counts as an error, and a per-IP limit is suggested when almost everything comes from a single client.
- Simulated account to try everything without credentials.

## 0.1.0

First version. It starts from the prototype of the ciberseguridad.blog article, with these changes in substance:

- The path condition is replayed and compiled with the same meaning. In the prototype they could differ.
- The engine only proposes conditions that the target WAF expresses exactly.
- At least one hostile signal is needed. A client looking automated is not enough.
- The comparison takes the time of day into account.
- The traffic of a reported attack does not become part of the baseline, unless someone rejects the proposal.
