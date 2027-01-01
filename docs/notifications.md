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
- **Recipients.** Up to 20 plain addresses, without display names. If the server refuses one of them nothing is sent, and the channel is retried: a partial delivery would write twice to the others.
- **The message.** Subject `OAW <event>: <title>`. The body carries the same lines as Teams and Slack, the "Deploy to" block and the rule. Every value in the HTML version is escaped, and line breaks are removed from whatever goes into a header. Headers: `Date`, `Message-ID` (the same on a retry), `Auto-Submitted: auto-generated`, `X-OAW-Event` and `X-OAW-Delivery`. Very long bodies are cut.
- **Destination rules.** The SMTP server obeys the same rules as any other address typed in the console: an internal one has to be in `[network] allowed`, and link-local and cloud metadata addresses are never opened. The connection is made directly: `[network] use_proxy` does not apply to SMTP.
- **Not covered.** No OAuth2 login (XOAUTH2), so a mail provider that has turned off password authentication needs a relay. No S/MIME or PGP, no DKIM signing by OAW itself.

## Testing a channel

The client page has "Send a test event" next to each saved channel. It sends a notice marked as a test and shows the answer: the HTTP status (250 for email) or the error. It is not stored or retried. In a local installation there is no such button: `oaw demo` shows the format in the terminal, and the first real alert is the test.

## When one fails

A failing channel delays only its own messages, and is retried with waits that grow up to an hour. Events asked for (see above) are dropped after 7 days, with a notice to the global channels; alerts still to be told are not dropped. The client page says which channel fails and why, and `GET /api/health` turns `ok` to false when something has waited more than 15 minutes. The details are in [Delivery](webhook.md#delivery).
