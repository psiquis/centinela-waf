# What leaves your network

Every outgoing connection Open Autonomous WAF (OAW) makes, what it carries and how to turn it off. Written for whoever has to answer "what does this tool send, and to whom" before installing it. Each entry names the code it was read from, so it can be checked.

OAW makes no other connection: no telemetry, no update check, and the pages load nothing from outside (the content policy of the SOC console has no external source). What stays on disk is in [SECURITY.md](../SECURITY.md#what-tenant-data-it-stores).

## Summary

| Destination | When | What is sent | How to turn it off |
| --- | --- | --- | --- |
| Your SIEM or the log API of your WAF | Every window, and when loading history | The query: domain or index, time range, field names | It is the input: there is no OAW without it |
| A model provider | Once per alert, only if models are configured | A summary of figures and labels. No IP address, full path, User-Agent, JA4 value, domain or client name | No `[llm]`, `[models]` or `[agents]`. Per client: "AI model" off on its page, or `tenants add --no-llm`. With Ollama on your own machine nothing leaves |
| Teams, Slack, a webhook or an SMTP server | Once per alert, plus reminders, expiry, notices about the server and, if a channel asks for them, approvals, closures and changes of rules in a WAF | The alert in text, the rule, the "Deploy to" block. With JA4, ASN and domain. The webhook body is a [documented contract](webhook.md) | Configure no channel. The default in local mode is the terminal |
| Whoever calls the HTTP API with a token | When they ask | What the owner of the token can see in the SOC console, as JSON | Create no token. Revoke with `oaw users token-revoke ID` |
| The Cloudflare API, to write | Only when a person approves and creates a rule, and when it is withdrawn | The rule expression, its action, a reference and a description | Off by default. Leave `allow_apply` unset |
| AbuseIPDB, VirusTotal, GreyNoise | Once per alert, only for clients that have it on with their own key | The public IP addresses of the alert that sent the most requests, up to 20 for each service (GreyNoise: IPv4 only). Nothing else: no path, domain, User-Agent or client name | Off by default. Per client, on its page: "Threat intelligence" |
| Publishers of the address lists | Once a day for each list you turn on | A plain download of their public file. Nothing about your traffic or your clients | Off by default. "Threat intelligence" page |
| A syslog server or webhook for the audit log | Continuously, only if `[audit]` is set | Every audit entry: who did what, with reasons and login addresses | Leave `[audit]` unset |

## Log sources

OAW reads and never writes. What it sends is the query.

- **Splunk, OpenSearch, Cortex XSIAM** (`src/oaw/sources/__init__.py`): the query you configured, with the time range of the window, and the credential of the connection in a header.
- **Cloudflare analytics** (`src/oaw/clients/cloudflare.py`): GraphQL queries with the zone identifier and the time range, and the list of zones the token can see.
- **AWS CloudWatch Logs, Azure Log Analytics, F5 Distributed Cloud** (`src/oaw/sources/aws_logs.py`, `azure_logs.py`, `f5_xc.py`): a query with the host, the log group, workspace or namespace, and the time range. Azure also gets a token request to the Microsoft login service.

The requests of the traffic come back from these services into the memory of the process. Of them, only aggregated counts are stored.

## Model providers

Built in `summary()` of `src/oaw/brief.py`, which its own comment describes as "the only thing a model sees". It is sent as JSON, with fixed instructions, by `src/oaw/review.py` through `src/oaw/llm.py`.

**What the summary has:**

- Window length and days of history.
- What changed: the kind of value (network, fingerprint, tool family, method, path), the value, and its share before and now.
- The signals that fired, as fixed sentences ("many 4xx errors").
- Measurements: number of requests, number of distinct clients and the share of the busiest one, distinct paths, percentages of 4xx, 5xx, probing and static files.
- Volume against the usual one, if that signal fired.
- The rule: its conditions, coverage, past traffic matched, action, expiry, and the alternatives that were discarded with the reason.
- Flags: known actor present, deployment window open, similar alerts on other services (a count).

**How each value travels:**

| Value | Sent as |
| --- | --- |
| IP addresses | Never. Only how many there were. With threat intelligence on, also how many of the busiest have abuse reports |
| JA4 fingerprint | `fingerprint_1`, `fingerprint_2`... The real value stays in the process |
| Network | The ASN (`AS64505`) and, for a few well-known networks, its name |
| User-Agent | Only the name of a browser or tool from a closed list (`Chrome/`), or one of the `ua_tokens` of your configuration. Never the full text |
| Path | Only a prefix written in your configuration (`/login`). Never the full path nor the sample paths |
| Domain, client name, service name, notes of analysts | Never |

**The path prefixes and `ua_tokens` go exactly as you wrote them.** A prefix such as `/acme-bank/login` tells the provider who the client is. Use a neutral prefix or leave that client without a model.

The report writer also receives the votes and the reasons of the reviewers, which are text written by the other models.

`tests/test_brief.py` has a test (`test_nothing_the_client_controls_reaches_a_prompt`) that fails if a full path, a User-Agent, an address or a JA4 value gets into what any model is sent.

Other requests to the provider: the list of its models and a one-word test question, when an administrator sets up or tests a connection, and a made-up alert when `oaw check` runs. None carries your data.

What the provider does with the summary is its own policy. OAW asks xAI not to store the answer (`"store": False` in `src/oaw/llm.py`); for the rest, read their terms. With OpenRouter the summary goes to OpenRouter and to whoever serves the model you chose.

## Notification channels

Built in `compose()` and `Remote._body()` of `src/oaw/notifications.py`. Unlike the models, a notification is meant for your own team and carries real values.

- **Teams and Slack:** a title with the service name and the alert identifier; the brief in text; what the review panel concluded; the proposed rule in neutral form and compiled for the WAF, which includes the JA4 value, the ASN and the path prefix; the "Deploy to" block with client, domain and the fields of the deployment target (zone, web ACL, policy...); and, on a server with `public_url`, a link to the alert.
- **Email:** the same title and lines as Teams and Slack, the "Deploy to" block and the compiled rule, as plain text and escaped HTML, to the recipients configured, through your SMTP server (`src/oaw/mail.py`). Subject with the event, the service and the alert identifier. It is encrypted to that server unless you set `allow_plain`; what happens to it beyond that server is the business of the mail systems on the way. A mailbox keeps it: treat the recipients as people who see the alerts. A template chooses what the message says, out of what is listed in [notifications.md](notifications.md#templates): it can put all of it, or less, and addresses in `bcc` receive the same. With the Postfix of `compose.yaml`, the mail waits in its queue (a Docker volume) until the relay takes it.
- **Webhook:** a JSON body with a versioned contract, [webhook.md](webhook.md) (schema 1) and its [JSON Schema](webhook.schema.json). Besides `schema` and `event` (`alert.created`, `alert.reminder`, `alert.expired`, `rule.expired`, `rule.withdrawal_due`, `notice` and, if asked for, `alert.reviewed`, `alert.approved`, `alert.closed`, `rule.applied`, `rule.withdrawn`), a delivery identifier it carries the alert identifier, the client (`tenant`) and service, status, decision and priority, the title and text lines, the rule in neutral form and compiled for the WAF, the "Deploy to" block, the brief, the votes of the review panel, the link to the console if `public_url` is set, and `data`: the stored figures of the alert (shifts, signals, measurements, alternatives, the networks and tool names involved, status codes and the number of distinct addresses). So it does carry JA4 values, network numbers and names, User-Agent tokens, your domain and the identifiers of your WAF (zone, policy). It never carries a client address, a credential, or the sample paths, which are removed before sending (`_no_paths`). The brief, the review panel and the note of a known actor are free text written by a model or a person: a receiver should treat it as untrusted. If the channel has a signing key, the body is signed with HMAC-SHA256 in `X-OAW-Signature`, over the date in `X-OAW-Date`, a dot and the body.
- **Notices about the server** (global channels only): a service that fails or falls behind, users added or changed, known actors, deployments and changes of sensitive settings, as a title and lines of text.

No IP address of the traffic is in any of them: OAW does not store them. A failed delivery is retried with growing waits, so a receiver that was down gets what it missed (the events that a channel asks for are dropped after 7 days, with a notice): see [Delivery](webhook.md#delivery).

Global channels (`[[notifications]]` of a server) receive the alerts of **all** tenants. Per-tenant channels receive only their own.

## The HTTP API and its tokens

This one is incoming: a tool of yours asks, and the server answers. A token ([api.md](api.md)) reads what its owner can see in the SOC console, for the owner's clients only: the alert queue, each alert with its evidence, rule, notes and history, the decision log, metrics and the report. It is the view of the console, so it can include what notifications leave out, such as the most requested paths of an alert. A token never reaches administration: no users, connections, secrets or model settings. Whoever holds the token holds that view, wherever they call from, so keep it in a secrets store and give it an owner who sees only the clients the integration serves. The address a token was last used from is kept.

## WAF APIs

- **Reading.** For a service with rule creation enabled, OAW reads the custom rules of the zone to recognise its own (`rules()` in `src/oaw/clients/cloudflare.py`).
- **Writing, Cloudflare only.** `apply_rule()` sends the expression, the action, a reference `oaw_<alert id>` and a description `OAW <alert id> [inst:<installation id>]`. With `description_names = true` in `[cloudflare]` the description also names who approved and who applied: it is off by default because the description is visible in the client's WAF. `withdraw()` deletes that rule and no other.
- **Every other WAF:** nothing is sent. The rule is text for a person to paste.

## Audit log forwarding

Only with `[audit]` (`src/oaw/forwarding.py`). Each entry goes as JSON: date, action, user, object or alert, tenant, service, the reason typed by the analyst and the detail, which for logins includes the IP address of whoever logged in or tried to. Syslog goes **without TLS**. The webhook can be signed like any other.

## What OAW refuses to connect to

On a server, the addresses typed in the console cannot be internal unless listed in `[network] allowed`, and link-local and cloud metadata addresses are never opened. Outgoing connections use HTTPS with the certificate validated and no redirects followed, unless `allow_http` is set on purpose for one connection. The detail is in [SECURITY.md](../SECURITY.md#soc-mode-server).
