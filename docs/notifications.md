# Notifications

Open Autonomous WAF (OAW) tells people and programs about its alerts through channels. This page covers the five kinds, how to choose what each one receives and what to do when one fails. The body of the generic webhook has its own page, [webhook.md](webhook.md); what leaves your network, [data-leaving-the-network.md](data-leaving-the-network.md).

| Type | For | What it receives |
| --- | --- | --- |
| `console` | Whoever reads the terminal or the log of the process | Text. The default when nothing is configured |
| `teams` | A Microsoft Teams channel, through its webhook address | An Adaptive Card |
| `slack` | A Slack channel, through an incoming webhook | A message with blocks |
| `webhook` | A SOAR, an automation tool or a script | [JSON, schema 1](webhook.md), with a signature and an authentication header if you want them |
| `email` | A mailbox or a distribution list | A message in plain text with a minimal HTML version |

## Where they are configured

- **Server file** (`[[notifications]]`): the channels of a local installation and, in SOC mode, the global ones, which receive the alerts of **all** clients and the notices about the server.
- **SOC console** (SOC mode, client page, administrators): the channels of one client, which receive only its alerts. One of each type per client. Addresses, keys and passwords are typed there and kept in `secrets.env`; the console never shows them again.

Secrets are never written in the configuration file: it names the environment variable that holds each one.

```toml
[[notifications]]
type = "slack"
url_env = "SLACK_WEBHOOK"

[[notifications]]
type = "webhook"
url_env = "SOAR_WEBHOOK"
signature_env = "SOAR_WEBHOOK_KEY"
auth_header = "X-Auth-Token"        # or auth_user = "oaw" for Basic
auth_env = "SOAR_WEBHOOK_TOKEN"
events = ["alert.created", "alert.closed", "rule.withdrawn"]

[[notifications]]
type = "email"
host = "smtp.example.com"
tls = "starttls"                    # "starttls" (default, port 587), "implicit" (465) or "none"
user = "oaw@example.com"            # with password_env, or neither
password_env = "SMTP_PASSWORD"
from = "oaw@example.com"
to = ["soc@example.com", "duty@example.com"]
```

`ca` names another certificate bundle for any of the remote types (in the SOC console, a file in the `ca` folder of the server). `allow_http = true` permits a webhook, Teams or Slack address without TLS.

## What each channel receives

`events` lists them. Without it a channel gets `alert.created`, `alert.reminder`, `alert.expired`, `rule.expired`, `rule.withdrawal_due` and `notice`. The others have to be asked for: `alert.reviewed`, `alert.approved`, `alert.closed`, `rule.applied` and `rule.withdrawn`. The meaning of each one is in [webhook.md](webhook.md#events) and applies to every type of channel. In the console they are the checkboxes under "Alerts" and "Rules".

## Email

- **Encryption.** STARTTLS or TLS from the start, with the certificate and the name of the server verified. A server that does not offer STARTTLS gets nothing: there is no fallback to plain text. `tls = "none"` is refused unless `allow_plain = true` is also set, because the alert and the password would cross the network unencrypted.
- **Login.** `user` and `password_env` together, or neither. The SOC console asks for the password again when the server, port, encryption, user or certificate changes.
- **Recipients.** `to`, and optionally `cc` and `bcc`: plain addresses without display names, 20 at most between the three. `bcc` addresses are never written in a header. If the server refuses one of them nothing is sent, and the channel is retried: a partial delivery would write twice to the others.
- **Sender.** `from` is the address. `from_name` is the name shown next to it, and `reply_to` where answers go.
- **The message.** Without a template, subject `OAW <event>: <title>`. The body carries the same lines as Teams and Slack, the "Deploy to" block and the rule. Every value in the HTML version is escaped, and line breaks are removed from whatever goes into a header. Headers: `Date`, `Message-ID` (the same on a retry), `Auto-Submitted: auto-generated`, `X-OAW-Event` and `X-OAW-Delivery`. Very long bodies are cut.
- **Destination rules.** The SMTP server obeys the same rules as any other address typed in the console: an internal one has to be in `[network] allowed`, and link-local and cloud metadata addresses are never opened. The connection is made directly: `[network] use_proxy` does not apply to SMTP.
- **Not covered by OAW itself.** No OAuth2 login (XOAUTH2), so a mail provider that has turned off password authentication needs a relay. No S/MIME or PGP, no DKIM signing. Attachments are not sent.

### One mail server for the whole platform

Set the server and the sender once; each client then only says who receives its notices and what they say. In the console, an administrator does it under **Mail server**: SMTP server, port, encryption, sender, and user and password if it asks for them. "Send a test" writes to the address you type, with the settings as saved. Saving or removing it asks for your password again, is written to the audit log and is told to the global channels. In the server file:

```toml
[mail_server]
host = "smtp.example.com"
from = "oaw@example.com"
from_name = "Example SOC"
user = "oaw"
password_env = "OAW_SMTP_PASSWORD"

[[notifications]]
type = "email"
to = ["soc@example.com"]
```

- An email notification **without `host`** uses it. It may set its own `from`, `from_name` and `reply_to`.
- One **with its own `host`** takes nothing from the platform's: the platform's password only goes to the platform's server.
- When the file has `[mail_server]`, it wins and the console shows it without changing it. A `[[notifications]]` without `host` needs the file's.
- It cannot be removed from the console while a client uses it.
- The password typed in the console is stored with the other secrets (`secrets.env`), never shown again, and has to be typed again if the server, port, encryption, user or certificate changes.

### Several email notifications

A client can have up to five email channels, each with its own recipients, template and events: the SOC gets every event with the technical detail, and the customer only a new alert, worded for them. In the console, "Add a mail notification"; give each one a `name` (lower case letters, digits and hyphens). In the file:

```toml
[[notifications]]
type = "email"
name = "customer"
host = "smtp.example.com"
from = "soc@example.com"
from_name = "Example SOC"
to = ["it@customer.example"]
bcc = ["archive@example.com"]
subject = "{{client}}: possible attack on {{domain}}"
body = """
Hello,

{{details}}

Reference: {{alert_id}}
"""
events = ["alert.created"]
```

An alert also goes to every other channel that asks for the event (Teams, Slack, webhook), so one alert can do several things at once.

Adding a `name` to a channel that had none makes it a new channel: in the console its password is asked again, and events waiting for the old one are dropped.

### Templates

`subject`, `body` (plain text) and `html` are optional. Write `{{variable}}` where a value of the alert goes. There are no conditions or loops, and a name that does not exist is refused when the channel is saved.

| Variable | What it holds |
|---|---|
| `client`, `domain`, `service`, `waf` | Whose alert it is and where |
| `alert_id`, `event`, `status`, `date` | Which alert, what happened to it and when the message was written (UTC) |
| `title`, `details` | The title and the lines the standard message carries |
| `rule`, `deploy` | The compiled rule and the "Deploy to" block |
| `link` | The alert in the console, in SOC mode with `public_url` |
| `ja4`, `asn`, `user_agent`, `method`, `path` | The conditions of the proposed rule |
| `requests`, `share` | Requests behind the alert and their share of the traffic |

- A value the alert does not have is left empty. A subject that ends up empty gets the standard one.
- **There is no variable for IP addresses:** OAW does not keep them with an alert. Nor for the signature a webhook uses, which is a secret.
- In `html`, every value is escaped. Without `html`, the HTML part is the text as it is.
- The console's test event fills the template with made-up values, so you can see it before a real alert.
- A notice about the server itself (a source that fails, events dropped) keeps the standard message.

### A mail server in the same deployment

OAW hands mail to an SMTP server. If you have none that it can use, `compose.yaml` has one: a [Postfix container](https://github.com/bokysan/docker-postfix) that keeps a queue, retries, and passes the mail to your provider (the "relay"). It is off unless you ask for the `mail` profile.

1. In `.env`:

   ```sh
   OAW_MAIL_DOMAINS=example.com            # required: domains mail is sent from
   OAW_MAIL_RELAY=[smtp.example.com]:587   # your provider
   OAW_MAIL_RELAY_USER=...
   OAW_MAIL_RELAY_PASSWORD=...
   ```

2. Start it: `docker compose --profile soc --profile mail up -d server proxy mail` (local mode: `docker compose --profile mail up -d`).
3. Let OAW reach it, in the configuration: `[network]` with `allowed = ["mail"]`.
4. Under **Mail server** in the console (or in the channel, or `[mail_server]`): server `mail`, port `587`, **send without TLS** (the hop stays inside Docker), no user.
5. Check it: `docker compose run --rm -T --no-deps --entrypoint python oaw - mail you@example.com < tools/mail_probe.py` sends an alert made from simulated traffic (in SOC mode, `--profile soc run ... server` instead of `oaw`).

- **To the relay, TLS is required and the certificate checked** (`OAW_MAIL_TLS=secure`). Otherwise the mail waits in the queue: `docker compose exec mail postqueue -p` shows why. For a relay with a certificate of your own, `encrypt` encrypts without checking it.
- **Without a relay** Postfix delivers to each recipient's server itself. That needs outbound port 25, and SPF, DKIM and a matching reverse DNS, or the mail ends up as spam. It also needs `OAW_MAIL_TLS=may`. Not tested here.
- **"Delivered" in OAW means the mail server accepted it.** What happens afterwards is in its log: `docker compose logs mail`. A message it cannot pass on for five days is given up.
- No port is published. Other containers of the `egress` network, and the host, can send through it: do not add containers you do not trust to that network.
- The container runs Postfix as root with a short list of capabilities, unlike the OAW containers.
- A recipient domain that publishes that it takes no mail (as `example.com` does) is refused.

## Testing a channel

The client page has "Send a test event" next to each saved channel. It sends a notice marked as a test and shows the answer: the HTTP status (250 for email) or the error. It is not stored or retried. In a local installation there is no such button: `oaw demo` shows the format in the terminal, and the first real alert is the test.

## When one fails

A failing channel delays only its own messages, and is retried with waits that grow up to an hour. Events asked for (see above) are dropped after 7 days, with a notice to the global channels; alerts still to be told are not dropped. The client page says which channel fails and why, and `GET /api/health` turns `ok` to false when something has waited more than 15 minutes. The details are in [Delivery](webhook.md#delivery).
