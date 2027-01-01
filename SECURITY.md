# Security

If you find a vulnerability, use **Security > Report a vulnerability** in this repository or write to hola@ciberseguridad.blog. Do not open a public issue.

Fixes go into the latest release only. This is a side project with one maintainer: reports are read, but there is no guaranteed response time.

## What the design protects

- **Writing is optional and a person decides it.** By default it only reads. To create rules in Cloudflare you have to set `allow_apply` in `[cloudflare]`, allow it in the service (`allow_apply`), give the token permission to edit the WAF and approve each rule. Who approves is written down first and the WAF is touched afterwards. The approval is for what was seen: if the rule, action or domain change, it is asked for again. In the SIEM a read-only user is enough.
- **The panel of local mode does not leave your machine.** It listens on 127.0.0.1, asks for a new key at every start, checks the server name and loads nothing from outside.
- **The attacker does not write into the rules.** JA4, ASN, method, path and User-Agent are validated against formats or closed lists before they become part of a rule.
- **The attacker does not talk to the LLM.** The model receives figures and labels. It never sees a User-Agent or a full path, and its answer is validated and cleaned before anyone reads it: a sentence with a figure that was not given, a link, the name of a site, an e-mail address or a command is removed whole.
- **A model can hold a rule back, never let one through.** A reviewer that rejects a rule makes it take two people, even if its reasons are removed. So does a panel that gave no opinion.
- **Personal data.** The IP address of the analyzed traffic is used in memory to count clients and is not stored. What stays on disk is detailed below.
- **Secrets.** In environment variables or in `secrets.env`, which is created with permissions for your user only and rejected if they are wider. Keys do not come back to the browser. Outgoing connections use HTTPS, with the certificate validated and no redirects followed, unless unencrypted `http` is allowed on purpose for a connection or channel (towards the machine itself it is accepted without asking).

## What it does not protect

- Whoever can write into the logs of the SIEM can influence what is detected.
- Whoever can run `oaw approve` identifies themselves with any name they like. The access control is that of the machine.
- **What a model writes is still an opinion.** The check of its text is a list of shapes (addresses, commands, figures), not an understanding of it. A model, or whoever controls its server, can still write a persuasive falsehood in plain words ("it is safe to approve").
- **One reviewer can influence the writer.** The report writer reads the reasons of the reviewers, marked in its instructions as untrusted text. That lowers the risk and does not remove it: the least trusted provider can still colour the prose of the brief. It cannot change the verdict, the votes, the confidence or the rule, which do not depend on the writer.
- A patient attacker can poison the baseline or stay below the threshold. See the [known limits](docs/testing-and-limits.md#known-limits).

## SOC mode server

`oaw server` exposes a web with users and stores data of several tenants. It is a prototype and has had no external security audit.

### What it protects

- **Isolation between tenants.** Every API query is filtered by the tenants of the user. What belongs to others answers 404, like what does not exist. It is an application-level control: all tenants share process, database and secrets file.
- **Passwords.** Stored with scrypt (n=131072, r=8, p=1; about 128 MB per computation) and their own salt. At least 12 characters, not one short piece repeated and without the user name. The answer is the same, and costs the same, for a user that does not exist. Only two are computed at once, so the server needs up to 256 MB for this. Passwords stored with a lower cost are rehashed at login.
- **Sessions.** A random token in an `HttpOnly` and `SameSite=Strict` cookie, with `Secure` if there is TLS or it starts with `--behind-proxy`. The database holds only its SHA-256. They last 12 hours at most and close after 60 minutes without activity of the person (`idle_minutes`). Changing the password or removing the user closes them.
- **Brute force.** After 5 failures of a user from an address, each further try from there waits twice as long as the one before, up to 15 minutes (429). No account is locked: from another address the right password gets in. From 30 failures on, the logins from that address are checked one at a time. These counters live in memory and are lost on restart. Behind a proxy, set `--behind-proxy` or everyone shares one address.
- **Access by client.** A person sees and decides only on their clients. Access profiles give a set of them to several people; one client never gets two roles, and no profile makes an administrator.
- **A second look at what matters.** The current password is asked for to create or take over an administrator, to turn rule creation on, to change the domain or target and to change the model connections or who plays each role. What relaxes a safeguard is only in the server file. A domain must be visible to the client's own Cloudflare token and can belong to one client only.
- **Exhaustion.** At most 128 connections at once and 32 per address (no per-address cap behind a proxy), 20 seconds for a request to arrive.
- **CSRF.** With a session, everything that changes something requires the `X-OAW: 1` header and a JSON body, besides the `SameSite=Strict` cookie. A request with an API token carries no cookie, so the header is not asked for, and a request with both a cookie and a token is refused.
- **Page.** CSP without external resources and with a nonce per response. The interface does not use `innerHTML`. Headers against framing and caching. In the browser it keeps the chosen language (`localStorage`) and, until they are sent or the session is closed with **Log out**, the drafts of a note or a reason (`sessionStorage`, gone with the tab).
- **Server name.** The `Host` header is validated, so that another website cannot arrive by pointing its domain here.
- **Startup.** Outside the local address it does not start without a certificate, unless `--behind-proxy` is given.
- **Destinations.** The addresses typed in the web (SIEM, notification channels) cannot be internal except those listed in `[network] allowed`. Link-local and cloud metadata addresses are never opened, also when written as NAT64, 6to4 or another IPv6 form that carries an IPv4 address. With an outgoing proxy (`[network] use_proxy`) the proxy resolves the names, so only the name can be checked beforehand: the proxy has to enforce this itself.
- **Secrets.** The database only stores the name of the variable. The API returns no secret. Changing the address of a connection forces typing it again, so that it cannot be sent to another server. A secret nothing uses any more is removed from `secrets.env`.

- **Channel secrets.** The secret of a notification channel is its address (Teams, Slack and webhook addresses carry their own token), its signing key, the value of the authentication header or Basic password of a webhook, or the SMTP password. In the server file each is the name of an environment variable; in the console they are written to `secrets.env` (permissions 600), under a name that starts with the prefix of the client, and the database keeps only that name. None is returned by the API, shown again, logged or written to the audit log. The header value and the SMTP password travel to wherever the channel points, so changing the address or server asks for them again. The test event and the SMTP connection obey the destination rules above.

### The static demo

`docs/demo/index.html` is the console with a fake server written in JavaScript and invented data. Its policy (`default-src 'none'`, `connect-src 'none'`) lets it connect nowhere, and it keeps nothing typed into it beyond the page, apart from the two items above. It is not the server: none of the protections of this section can be tried there.

### What it does not protect and what is assumed

- **There is a proxy with TLS** in front, or your own certificate. With `--behind-proxy` the server speaks in clear text: the network between the proxy and Open Autonomous WAF has to be trusted, and nobody else must be able to reach the port.
- **The proxy sets the address of the client.** With `--behind-proxy` the last entry of `X-Forwarded-For` is believed. If the server can be reached without going through the proxy, anyone can forge it and dodge the limit per address.
- **Management network.** It is not meant to be published on the Internet. There is no single sign-on, and the second factor is optional: each user turns it on for themselves and nothing forces it, so an account without it is protected by its password alone.
- **What the second factor covers.** It is TOTP (RFC 6238, six digits every 30 seconds) asked for at login, with ten single-use recovery codes. It stops whoever has only the password. It does not stop whoever has a session cookie, the machine or the database: the secret is kept unencrypted in the database, and in every backup of it, because the standard library has no authenticated cipher to wrap it with. Recovery codes are kept as SHA-256. Treat backups as you treat the database (permissions 600). Turning it on or off asks for the password (and, to turn it off, a current code or a recovery code) and closes the other sessions of the user. Sensitive administration actions ask for the password again, not for a code.
- **Guessing codes.** Wrong codes that came with the right password are counted per account, whatever the address: after five, each further one waits twice as long, up to 15 minutes, which leaves about a hundred guesses a day. Someone who has the password can therefore delay the codes of that user, never someone who does not. Recovery codes are not delayed, so the user still gets in and changes the password. Such a failure is audited as `second_factor_failed`, and the fifth in a row, a turned-off factor, a reset and a recovery code used go to the global notification channels.
- **API tokens.** A token (`Authorization: Bearer oaw_...`) is a password for a program: whoever has it acts within its scope, from any address, until it expires or is revoked, and the second factor does not apply to its requests. The server stores only its SHA-256 hash and shows it once. Creating one asks for the password and, with a second factor on, a code; a new `decide` token is announced on the global channels. Changing the password or turning the second factor on revokes the tokens of that user. Everything a token writes is in the audit log with its id.
- **What a stolen token can do, at worst**, in the clients its owner serves and nowhere else:
  - *Never, with any token:* create or withdraw a rule in a WAF (`apply` is refused, and so is closing an alert whose rule the server created, whatever `allow_apply` says); administer; read a secret, a connection, the configuration, the users or the administration log; change a password or a second factor; create, list or keep tokens.
  - *A `read` token:* read everything its owner reads there. That is more than a webhook body carries: sample paths, the query for the SIEM, notes and the history with the names of people.
  - *A `decide` token, besides:* approve a rule (a person still has to create it; with dual approval the approval counts as its owner's), close alerts whose rule is not in a WAF, add a known actor for up to 30 days and open a deployment window for up to 24 hours at a time. **That is enough to blind detection for those clients for a while**: closing alerts sends no notice, known actors and deployment windows do. It can also write notes, assign alerts and mark a rule as applied or withdrawn by hand.
  - Limits and the list of routes are in [docs/api.md](docs/api.md).
- **Accepted trade-offs of tokens and the audit log.** Known and left as they are:
  - Tokens that are not valid are slowed down per address and good ones never are, so guessing is bounded only by the size of the token (256 random bits), which is enough.
  - The ceiling of 300 requests a minute is per token and counted in fixed minutes: a user with 20 tokens can make 6,000 a minute, and one token up to 600 across the turn of a minute. Limiting beyond that is the job of the proxy.
  - An administrator sees who holds tokens through `GET /api/tokens` or `oaw users tokens NAME`, not in the console: there is no page for it yet. A new `decide` token does send a notice.
  - Failed tokens and failed logins of one address share the same ration of 30 audit entries an hour: beyond it they are only in the log file.
  - In the administration log the plain `detail` text ends in `token=<id>` when a token acted, and a person can type that same text into a reason or a label. The `data` column (JSON) cannot be forged that way: it is the one to trust and the one to forward.
  - A proxy in front that adds its own `Authorization: Bearer` header makes every console request fail with `400`: the proxy has to remove the header, or use another scheme.
  - Someone who has the password of a user with a second factor can keep that user's codes refused by sending wrong ones (see above). The way out is a recovery code followed by a new password; an administrator can clear the count.
  - A figure that is not a number (`NaN`) would be written into a webhook body as invalid JSON, correctly signed. None has been seen in the figures that are sent.
- **A lost device.** With no device and no recovery codes, `oaw users totp-reset NAME` turns the factor off and closes the sessions of that user. It asks for no session, like the rest of `oaw users`: whoever has the machine has everything.
- **Saturation.** The caps above do not protect from an attacker with many addresses, or behind the same proxy as everyone else: limiting is then the job of the proxy.
- **Whoever has the machine has everything.** `secrets.env` is in clear text with permissions 600 and the database is not encrypted. The commands `oaw users`, `tenants`, `backup` and `export` ask for no session.
- **Administrators are trusted.** They choose the addresses the server connects to, including those of the internal network.
- **Global channels receive the alerts of all tenants.** The `[[notifications]]` of the server configuration must belong to the SOC only.
- **The audit log is not tamper-proof.** Entries are chained by hash, which `oaw audit-verify` checks: it shows edits and removals made by hand, not a rewrite of the whole chain. It records logins, logouts, failed logins, refusals and downloads, but not queries. If you need it elsewhere, forward it with `[audit]` (syslog without TLS or signed webhook). Administration changes do not appear in `oaw export`.
- **Rules outlive a stopped server.** Cloudflare rules have no expiry of their own: if OAW is not running, nothing withdraws them.
- **Rule creation is barely tested against the real product.** One rule has been created and withdrawn on one zone. Withdrawal on expiry has not been seen against the real Cloudflare API.

### What tenant data it stores

| Data | Content | For how long |
| --- | --- | --- |
| Aggregated traffic | Counts per window of: JA4, ASN, names of browser or tool from a list, method and configured path prefix; with 4xx errors, probes and static assets | The largest `baseline_days` of the active services, plus one day |
| Alerts | Domain, evidence (those same values), number of requests and of distinct IP addresses, up to ten sample paths, rule and explanation of the model | `retention_days` (400) since the last activity |
| Decisions and notes | User, date and free text typed by the analyst | As long as their alert |
| Administration changes | User, date and what changed. Of addresses, only scheme and server. Logins, logouts, failed logins and refusals carry the IP address of whoever made them; the same is sent to `[audit]` if configured | `retention_days` |
| Inventory | Name and contact of the tenant, addresses of its SIEMs, domains and paths | Until the client is purged. Removals keep it |
| Sessions | Hash of the token, user and expiry | Until they expire |
| API tokens | SHA-256 of the token, its id, owner, name, scope, dates and the address it was last used from | Kept after expiry or revocation, for the record |
| Second factor | The TOTP secret, unencrypted, and the SHA-256 of each recovery code | Until the user turns it off |

No full IP addresses or User-Agents of the traffic are stored. Of the full paths up to ten samples per alert are stored, with whatever looks like an email address or a token replaced by "…": other personal data in a path (a customer number, a name) remains. IP addresses of whoever logs into the server, or tries to, are kept in memory for the delay, written to the log of the process and stored in the audit log for `retention_days`. How long the process log is kept depends on your system. The server does not log every request; your proxy may.

What leaves the machine: the notifications (domain, figures and rule) towards Teams, Slack, the webhook or the mail server, and the figures and labels towards the model, if one is configured and the tenant allows it. The full list is in [What leaves your network](docs/data-leaving-the-network.md). `oaw tenants purge` erases a client from the database and its secrets; it does not reach backups, forwarded audit entries, notifications already sent or logs.
