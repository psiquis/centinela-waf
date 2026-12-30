# Operating Centinela in SOC mode

A guide for whoever installs and maintains the server. What it is for and which roles exist is in the [README](../README.md#soc-mode). The threat model is in [SECURITY.md](../SECURITY.md#soc-mode-server).

It is a prototype. The server has been tested with its automated tests and with the demo, not in production.

## Parts and files

One process (`centinela server`) serves the web and watches in a thread. Everything that has to be kept is next to the configuration:

| File | What it is |
| --- | --- |
| `centinela.toml` (or the one given with `-c`) | General configuration. Changes need a restart |
| The database (`database`) and its `-wal` and `-shm` | Inventory, users, history, alerts and audit log |
| `secrets.env` | Secrets of connections and notifications. Permissions 600 |
| `ca/` | Certificates of the internal CAs of your SIEMs, if needed |

The folder of the configuration has to be writable by the process: it writes `secrets.env` there.

Do not run `centinela run --loop` on the same database while the server is running. The server already watches.

## Deployment with TLS

The server listens **without encryption**. Outside `127.0.0.1` it does not start without one of these two.

With a reverse proxy that does the TLS (recommended):

```bash
centinela -c soc.toml server --listen 127.0.0.1:8765 --behind-proxy --name soc.example.com
```

The proxy has to keep the `Host` header, add `X-Forwarded-For` with the address of the client, and be the only thing that reaches the port. `--name` is the name it is reached by; it can be repeated.

With your own certificate, without a proxy:

```bash
centinela -c soc.toml server --listen 0.0.0.0:8765 --cert soc.pem --key soc.key --name soc.example.com
```

### With Docker Compose

`compose.yaml` has the `server` service and an example Caddy ([`examples/Caddyfile`](../examples/Caddyfile)). The server and the proxy share an internal network, and the port of the server is not published. The file has been validated with `docker compose config`. The composition has never been started, so try it before trusting it.

```bash
cp examples/soc.toml soc.toml                  # adjust what you want
export CENTINELA_NAME=soc.example.com          # or put it in .env
docker compose --profile soc build
docker compose --profile soc run --rm server users add admin --role admin
docker compose --profile soc up -d server proxy
```

`soc.toml` has to exist before starting and uid 10001 has to be able to read it. The database and `secrets.env` stay in the `soc-data` volume.

## Variables and secrets

The secret of each connection is stored in `secrets.env` under the name `CENT_<TENANT>_<CONNECTION>`, in upper case and with `_` instead of `-`. The connection `splunk-pro` of the tenant `my-bank` uses `CENT_MY_BANK_SPLUNK_PRO`. Notifications use `CENT_<TENANT>_NOTIFICATION_<TYPE>_URL` and, if signed, `..._SIGNATURE`.

- An environment variable with the same name takes precedence over the file. The web cannot change it.
- The secrets of the server (`[llm]`, `[[notifications]]`, `[cloudflare]`) go in environment variables or in the same file.
- If the group or others can read `secrets.env`, Centinela refuses to read it.

## Users and tenants from the console

```bash
centinela -c soc.toml users add ana --role analyst --tenants acme,globex
centinela -c soc.toml users password ana     # changes the password and closes their sessions
centinela -c soc.toml users remove ana
centinela -c soc.toml users list
centinela -c soc.toml tenants add acme --name ACME
centinela -c soc.toml tenants remove acme
centinela -c soc.toml tenants purge acme --yes   # erases everything of that client; cannot be undone
```

Connections and services are registered in the web. Removing keeps history and audit log, and deletes the secrets nothing uses any more. `purge` also erases history, alerts, audit entries and inventory; it refuses while rules of that client are in a WAF unless `--force` is given. It does not reach copies already made: backups, forwarded audit entries, notifications and logs.

Passwords need at least 12 characters, and are refused if they are one short piece repeated or contain the user name.

## Settings that only the server file has

```toml
public_url = "https://centinela.example"   # notifications link to the alert

[permissions."acme/shop"]                  # or "acme/*"
allow_visitor_impact = true                # create actions visitors notice
allow_block = true                         # create blocking actions
dual_approval = false                      # one person approves and creates

[cloudflare]
allow_apply = true
description_names = false                  # true: rule descriptions name who approved
```

## Registering connections

On the page of the client, step 2. The identifier takes lowercase letters, digits and hyphens.

A connection is tried when it is saved, if there is something to try it with, and shows **Verified**, **Not verified** or **Failing**. That is the result of the last test, not continuous monitoring.

| Type | Address | Secret | Also |
| --- | --- | --- | --- |
| Cloudflare | Not needed | API token. To read: `Zone > Zone > Read` and `Zone > Analytics > Read`. To create rules: also `Zone > Zone WAF > Edit` | |
| Splunk | That of the management API, for example `https://splunk.example.com:8089` | Token | |
| Cortex XSIAM | `https://api-….paloaltonetworks.com` | API key | Identifier and type of the key |
| OpenSearch, Wazuh Indexer or Elasticsearch | For example `https://opensearch.example.com:9200` | Password or API key. Optional | User, if it is with a password |

- Use read-only accounts in the SIEM.
- If the SIEM uses an internal CA, copy its certificate into `ca/` and type only the file name in "Advanced options".
- Unencrypted `http` is only accepted towards the machine itself, or by ticking the box on a trusted network.
- Changing the address or the way of connecting means typing the secret again.
- Turning rule creation on, and changing the domain, the deployment target or, with creation on, the connection, asks for your password again. The domain has to be visible with the Cloudflare connection of that client and cannot be registered for another one.
- **Test** makes a real request. For a SIEM it needs to know the query: use **Test reading** when registering the service.

### Services

Step 3 chooses the WAF, the connection, the domain, the sensitive paths and how often it is analyzed. With a SIEM, also the index or dataset and the query. Check that the field names in the query are yours. With Wazuh, point to an index with the full access logs: alerts only hold part of the traffic.

**Where to apply the rule.** Each service has optional fields that say where its rules go in that WAF (see [Deploy to](../README.md#deploy-to-where-each-rule-goes)). They are printed with every proposal. Only their format is checked. The required ones have to be filled in before a rule can be approved: whoever is on duty at night should not have to find out which web ACL or policy a client uses.

"Field format" chooses the template of names the query is written with:

| Template | State |
| --- | --- |
| Cloudflare Logpush (`http_requests`) | Names of the product |
| Akamai DataStream 2, AWS ALB (Athena), CloudFront, Azure Front Door, F5 XC | **Not verified against the product: check the field names** |
| Normalized names | For those who rename in the SIEM |

The templates do not have every field (ASN, JA4 or the action of the WAF are often missing): the page says which required ones are missing, and the others are left unused. AWS WAF logs do not carry the response status, so there is no template for them. In XSIAM, remove `SecurityAction` from the query if your ingestion does not export it.

The history is requested in six-hour chunks from OpenSearch and, from Splunk, only if the query contains `{step}` (the one the page generates does). Cloudflare analytics is also read in longer stretches. XSIAM is read window by window.

To create rules in Cloudflare while reading the logs from a SIEM, choose a Cloudflare connection in "Cloudflare connection used to create rules" and find the domain. Exceptions are typed in the form, one per line (`asn=64500 path=/api/health`). The settings of the engine and the conditions are not there: they are sent through the API (`POST /api/tenants/ID/services`) with the same keys as in the file of local mode.

On the page, each service also has **Known actors** (see the [README](../README.md#how-it-works)) and **Deployments**: while an announced one lasts, changes of client version raise no rule. Only one can be open per service.

### Notifications

In step 4, per tenant: Teams, Slack or webhook, in the language of the client (English or Spanish). The global channels go in `[[notifications]]` of the configuration and receive the alerts of all tenants. They also receive, in English, the notices about the server: a service that fails, falls behind or comes back (at most one an hour per service), users added or whose role changes, known actors, deployments and changes of sensitive settings.

The explanation of the model is not translated.

## Working with several clients

The switcher in the header chooses a client or all of them and applies to the queue, the metrics, the audit log and the client pages. It is part of the address (`#queue?client=acme`), so it survives a reload and can be sent to a colleague, who sees it only if that client is theirs. **Overview** gives one row per client: pending alerts by priority, the oldest one, services watched or failing, rules in a WAF and last activity.

The console is in English and Spanish (header, or `?lang=es`). The command line and the explanations of the model are in English.

## Backups

```bash
centinela -c soc.toml backup /backups/centinela-$(date +%F).db
```

It is a consistent copy with the server running. It does **not** include `secrets.env`, the configuration or `ca/`: copy them separately and protect them.

With Compose: `docker compose --profile soc run --rm server backup /var/lib/centinela/backup.db` and take the file out with `docker compose --profile soc cp server:/var/lib/centinela/backup.db .`.

To restore: stop the server, put the copy where the database was, delete the old `-wal` and `-shm` files and start.

## Retention

- Aggregated traffic is deleted after the largest `baseline_days` of the active services, plus one day. If no service is active, it is not deleted.
- `retention_days` (400 by default, between 30 and 3650) applies to the audit log of administration and to alerts without activity in that time, with their decisions, notes and delivery records. An alert whose rule is still in the WAF is not deleted.
- The watcher does the deletion in every cycle. The database file does not shrink on its own.

If you need to keep more, raise the value or export first:

```bash
centinela -c soc.toml export --since 2027-01-01 [--tenant acme] > decisions.jsonl
```

## What is audited

- On each alert: approving, rejecting, closing as legitimate or handled elsewhere, expiring, creating and withdrawing the rule (also by hand), assigning and unassigning. With user, date and reason. Notes, with their author.
- In administration: additions, changes and removals of tenants, connections, services and users, password changes, known actors and deployments. Logins, logouts, failed logins and requests refused for lack of permission, each with the IP address (at most 30 refusals an hour per address). Downloads and copies of rules and of the report (with a limit per user). What is done from the console is signed as `console`.
- Not audited: viewing or testing a connection. Copying the text of a rule by hand from the screen leaves no trace.
- Each entry carries the hash of the one before. `centinela -c soc.toml audit-verify` reports entries edited or removed by hand. It does not stop somebody who rewrites the whole chain: for that, forward the log outside.

To keep a copy outside the server:

```toml
[audit]
syslog = "tcp://siem.example.com:514"   # or udp://
webhook_env = "AUDIT_WEBHOOK"           # variable holding the URL
signature_env = "AUDIT_SIGNATURE"       # optional
```

Syslog goes **without TLS**: use it only on a trusted network. The first delivery sends everything stored. Whatever cannot be delivered is retried from where it stopped.

## Upgrading

1. Make a backup.
2. Stop the server, install the new version and start it. The database migrates on its own.
3. Check with `centinela -c soc.toml check`.

### From 0.6.0 to 0.7.0

The database goes to schema 8. Read "Before upgrading" in the [changelog](../CHANGELOG.md), then look for the warnings about permissions in the log of the first start. Scripts that call the API to approve need a `reason`.

### From 0.5.0 to 0.6.0

Nothing to convert. Fill in the deployment target of each service.

### From 0.4.0 to 0.5.0

This release is a breaking change: everything is now in English. Before step 2, convert the files once:

```bash
centinela migrate-config soc.toml
```

It rewrites the configuration (the original is left next to it, with the `.0.4.bak` suffix; comments are only in that copy) and renames `secretos.env` to `secrets.env`. The database goes to schema 7: tables, columns and stored values are renamed. A version before 0.5.0 cannot open it, so going back means restoring the backup, together with the old configuration and `secretos.env`.

Also review what is outside Centinela: scripts that call the commands or the API, monitoring of the health endpoint (`/api/health`, with new field names), and the names of the Compose services (`server`, `proxy`) and volumes (`data`, `soc-data`). **The new Compose volume starts empty**: copy your database and secrets into it before starting.

The migration has been tested with a small database written by 0.4.0, not with a large production one.

### From 0.3.x

The migrations chain: the database goes through every schema up to 8. Note what changed on the way in the [changelog](../CHANGELOG.md), above all that no rule is created until each service has `allow_apply`, and that internal addresses of SIEMs and notifications have to be listed in `[network] allowed`.

## Monitoring the server

- `GET /api/health`, without a session: `ok`, `max_lag_minutes`, `watcher`, `services_ok`, `services_with_error`, `stuck_notifications` and `rules_pending_withdrawal`. With a session it adds `services`, with the status of each one you can see. The request has to carry an accepted `Host`.
  - It answers **503** if the watcher or the notification thread are not running, or if the watcher has not advanced for more than 900 seconds. Otherwise it answers 200.
  - `ok` is false, with 200, if some service fails or is behind (also one that has no data yet), if a notification has been undelivered for more than 15 minutes or if a rule is left to withdraw. Watch both the status code and the field.
- `centinela -c soc.toml health`: ends with an error if some service is behind.
- `--log-json` to take the log to the SIEM.

## When something fails

| Symptom | What to look at |
| --- | --- |
| It does not start: "is not a local address" | `--behind-proxy`, or `--cert` and `--key`, is missing |
| 403 "address not allowed" | The name in the browser is not in `--name`, or the proxy changes `Host` |
| "Too many attempts" at login | After 5 failures each try from that address for that user has to wait, twice as long each time, up to 15 minutes. From another address the right password gets in. An administrator can clear it in **Users** |
| The session closes by itself | 60 minutes without activity (`idle_minutes`) or 12 hours since logging in |
| All logins are slow | `--behind-proxy` is missing and everyone arrives with the IP of the proxy, which piles up everybody's failures |
| Service in "Error" | The client page shows the reason to the administrator; the detail is in the log. Test the connection and the query |
| Service "Behind" | The SIEM does not deliver the complete window, or the cycle cannot keep up. Raise `delay_minutes` if logs arrive late |
| "No data yet" or no rules | History is missing: by default it needs 6 of 7 days |
| Three failures loading the history | It watches with what there is and keeps retrying, further and further apart (at most every hour). It shows in the health |
| Outdated history | The way paths or User-Agents are grouped has changed. Press "Reload history" on the page |
| Alert "window not analyzed because of its volume" | A window has failed 5 times: it may be a volumetric attack. Look at the WAF and the SIEM |
| "Connecting to ... is not allowed" when saving or testing | It is an internal destination: add it to `[network] allowed` |
| Notifications do not arrive | The client page says which channel fails. It is retried with growing waits |
| The rule is still in Cloudflare | The server was stopped or Cloudflare failed. It is retried in every cycle. If the alert says "It could not be withdrawn: do it by hand", follow the steps below |
| The server has been stopped | It analyzes at most the last day. On starting it loads the earlier gap as history, without alerts |

### Withdrawing a rule by hand

Cloudflare rules have no expiry of their own: while Centinela is stopped, nothing withdraws them.

1. In the Cloudflare dashboard, open the domain and go to **Security > WAF > Custom rules**.
2. Find the rule by its description, which starts with `Centinela <alert identifier>`. Its reference in the API is `centinela_<identifier>`.
3. Delete it.

Centinela looks for it on the next retry and, if it is no longer there, considers it withdrawn. Meanwhile the health counts it in `rules_pending_withdrawal`.

Each description also carries `[inst:…]`, which identifies the installation that created it. Centinela does not delete the rules of another installation: it only warns in the log.

Rules created by 0.4.0 keep their Spanish description; they are found by their reference and installation mark, which have not changed.

## Known limits

- One process. It watches up to `workers` services at once (4). If all threads are waiting for a slow SIEM, the rest wait for the next pass. How many services it can take has not been measured.
- SQLite on local disk. No high availability or distribution across nodes.
- No SSO (SAML or OIDC) and no second factor.
- The search box of the queue only searches the page that is shown.
- Direct writing only in Cloudflare.
- Connections, services and users cannot be permanently deleted one by one; a whole client can (`tenants purge`).
- The limits of the engine are those of the [README](../README.md#known-limits).

## What it does not detect

Result of `centinela evaluate` in 0.7.0, section `extended`, 20 repetitions per case, without tuning any threshold for these cases. The configured known actors are the network of the integration, the crawler and the DAST.

| Case | Without known actors | With known actors |
| --- | --- | --- |
| Legitimate: monthly B2B integration from a cloud, 35% of 404 | **Proposes a rule**, 20 of 20 | No alert |
| Legitimate: hired DAST | **Proposes a rule**, 20 of 20 | No alert |
| Legitimate: new version of the app with a 401 loop | **Proposes a rule**, 20 of 20 | **Proposes a rule**, 20 of 20 |
| Legitimate: Bingbot on removed URLs | Alert without a rule, 20 of 20 | No alert |
| Legitimate: Googlebot on removed URLs | Alert without a rule, 20 of 20 | Same |
| Legitimate: browser update while a static file answers 404 | Alert without a rule, 20 of 20 | Same |
| Legitimate: one company network with expired passwords | Alert without a rule, 20 of 20 (with a volume signal in 15) | Same |
| Attack: L7 flood with real browsers | Volume alert, no rule, 20 of 20 | Same |
| Attack: credential stuffing that answers 200 or 302 | Volume alert, no rule, 20 of 20 | Same |
| Attack: scraping the API with the fingerprint of the app | **Not detected**, 20 of 20 | Same |
| Attack: scanner with a rotating fingerprint | **Not detected**, 20 of 20 | Same |

- Against the 401 loop of a new version, what helps is announcing the deployment: the alert still fires, but without a rule.
- The volume alert against credential stuffing depends on the size of the site: it is the sensitive path or the total that has to multiply. In a review, on a site of about 450 requests per window, it was raised 0 times out of 8.
- Volume detection has been measured with a synthetic history for the same time of day, all of the same size. With the irregular traffic of a real site it will fire differently.
- A source without JA4 proposes no rule against a single network with many addresses and a common browser, which also leaves some real attacks with an alert and no rule.
- There is no per-client rate limit and no per-session analysis, so whatever is spread over many fingerprints without changing the proportions goes unnoticed.

## Performance

Measured with `tools/benchmark.py` on a 2-CPU machine, with synthetic data and simulated sources. "Before" is the approach of 0.3.1 reproduced by the script, not an installed 0.3.1. These figures were taken with 0.4.0 and have not been measured again.

| What | Before | 0.4.0 |
| --- | --- | --- |
| 28-day baseline (458,482 detail rows, 281,259 hourly) | 0.45 s | 0.28 s |
| Loading 3 days of history, source of 50 ms per query | 432 queries, 26.0 s | 12 queries, 0.8 s |
| One pass of 8 services, source of 1 s | 8.1 s | 2.1 s |

The gain in the baseline depends on how much the traffic repeats among the windows of an hour. The aggregates take disk space on top of the detail.
