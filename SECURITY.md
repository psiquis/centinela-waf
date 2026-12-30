# Security

If you find a vulnerability, use **Security > Report a vulnerability** in this repository or write to hola@ciberseguridad.blog. Do not open a public issue.

## What the design protects

- **Writing is optional and a person decides it.** By default it only reads. To create rules in Cloudflare you have to set `allow_apply` in `[cloudflare]`, allow it in the service (`allow_apply`), give the token permission to edit the WAF and approve each rule. Who approves is written down first and the WAF is touched afterwards. In the SIEM a read-only user is enough.
- **The panel of local mode does not leave your machine.** It listens on 127.0.0.1, asks for a new key at every start, checks the server name and loads nothing from outside.
- **The attacker does not write into the rules.** JA4, ASN, method, path and User-Agent are validated against formats or closed lists before they become part of a rule.
- **The attacker does not talk to the LLM.** The model receives figures and labels. It never sees a User-Agent or a full path, and its answer is validated and cleaned before being sent to the notification channel.
- **Personal data.** The IP address of the analyzed traffic is used in memory to count clients and is not stored. What stays on disk is detailed below.
- **Secrets.** In environment variables or in `secrets.env`, which is created with permissions for your user only and rejected if they are wider. Keys do not come back to the browser. HTTPS is required, the certificate is validated and redirects are not followed.

## What it does not protect

- Whoever can write into the logs of the SIEM can influence what is detected.
- Whoever can run `centinela approve` identifies themselves with any name they like. The access control is that of the machine.
- A patient attacker can poison the baseline or stay below the threshold. See the limits in the README.

## SOC mode server

`centinela server` exposes a web with users and stores data of several tenants. It is a prototype and has had no external security audit.

### What it protects

- **Isolation between tenants.** Every API query is filtered by the tenants of the user. What belongs to others answers 404, like what does not exist. It is an application-level control: all tenants share process, database and secrets file.
- **Passwords.** Stored with scrypt (n=131072, r=8, p=1; about 128 MB per computation) and their own salt. At least 12 characters. The answer is the same, and costs the same, for a user that does not exist. Only two are computed at once, so the server needs up to 256 MB for this. Passwords stored with a lower cost are rehashed at login.
- **Sessions.** A random token in an `HttpOnly` and `SameSite=Strict` cookie, with `Secure` if there is TLS or it starts with `--behind-proxy`. The database holds only its SHA-256. They last 12 hours at most and close after 60 minutes without activity of the person (`idle_minutes`). Changing the password or removing the user closes them.
- **Brute force.** 5 failures lock the account for 15 minutes. Also, 10 failed logins of a user from one address in 15 minutes return 429. From 30 failures on, the logins from that address are checked one at a time, without rejecting whoever gets it right. These counters live in memory and are lost on restart.
- **CSRF.** Everything that changes something requires the `X-Centinela: 1` header and a JSON body, besides the `SameSite=Strict` cookie.
- **Page.** CSP without external resources and with a nonce per response. The interface does not use `innerHTML`. Headers against framing and caching. In the browser it keeps the chosen language (`localStorage`) and, until they are sent or the session is closed with **Log out**, the drafts of a note or a reason (`sessionStorage`, gone with the tab).
- **Server name.** The `Host` header is validated, so that another website cannot arrive by pointing its domain here.
- **Startup.** Outside the local address it does not start without a certificate, unless `--behind-proxy` is given.
- **Destinations.** The addresses typed in the web (SIEM, notification channels) cannot be internal except those in `[network] allowed`. Link-local and cloud metadata addresses are never opened.
- **Secrets.** The database only stores the name of the variable. The API returns no secret. Changing the address of a connection forces typing it again, so that it cannot be sent to another server.

### The static demo

`docs/demo/index.html` is the console with a fake server written in JavaScript and invented data. Its policy (`default-src 'none'`, `connect-src 'none'`) lets it connect nowhere, and it keeps nothing typed into it beyond the page, apart from the two items above. It is not the server: none of the protections of this section can be tried there.

### The downside of locking

Whoever knows a user name can lock it on purpose by failing five times, and repeat it every 15 minutes. The limit per address slows this down in part. An administrator unlocks from **Users**. If the locked one is the only administrator, from the machine: `centinela users password NAME`.

### What it does not protect and what is assumed

- **There is a proxy with TLS** in front, or your own certificate. With `--behind-proxy` the server speaks in clear text: the network between the proxy and Centinela has to be trusted, and nobody else must be able to reach the port.
- **The proxy sets the address of the client.** With `--behind-proxy` the last entry of `X-Forwarded-For` is believed. If the server can be reached without going through the proxy, anyone can forge it and dodge the limit per address.
- **Management network.** It is not meant to be published on the Internet. There is no second factor and no single sign-on.
- **Saturation.** There is a cap of 128 simultaneous connections and 20 seconds for each request to arrive. It does not protect from an attacker who fills every slot: limiting per address is the job of the proxy.
- **Whoever has the machine has everything.** `secrets.env` is in clear text with permissions 600 and the database is not encrypted. The commands `centinela users`, `tenants`, `backup` and `export` ask for no session.
- **Administrators are trusted.** They choose the addresses the server connects to, including those of the internal network.
- **Global channels receive the alerts of all tenants.** The `[[notifications]]` of the server configuration must belong to the SOC only.
- **The audit log is not tamper-proof.** It is one more table. It records logins, logouts and downloads, but not queries. If you need it elsewhere, forward it with `[audit]` (syslog without TLS or signed webhook). Administration changes do not appear in `centinela export`.

### What tenant data it stores

| Data | Content | For how long |
| --- | --- | --- |
| Aggregated traffic | Counts per window of: JA4, ASN, names of browser or tool from a list, method and configured path prefix; with 4xx errors, probes and static assets | The largest `baseline_days` of the active services, plus one day |
| Alerts | Domain, evidence (those same values), number of requests and of distinct IP addresses, up to ten sample paths, rule and explanation of the model | `retention_days` (400) since the last activity |
| Decisions and notes | User, date and free text typed by the analyst | As long as their alert |
| Administration changes | User, date and what changed. Of addresses, only scheme and server | `retention_days` |
| Inventory | Name and contact of the tenant, addresses of its SIEMs, domains and paths | Always. Removals delete nothing |
| Sessions | Hash of the token, user and expiry. No IP address | Until they expire |

No full IP addresses or User-Agents of the traffic are stored. Of the full paths up to ten samples per alert are stored, with whatever looks like an email address or a token replaced by "…": other personal data in a path (a customer number, a name) remains. The only IP address processed is that of whoever tries to log into the server: it is in memory for 15 minutes and, if the attempt fails, **it is written into the log of the process** (`failed login from …`). How long that log is kept depends on your system. The server does not log every request; your proxy may.

What leaves the machine: the notifications (domain, figures and rule) towards Teams, Slack or the webhook, and the figures and labels towards the model, if one is configured and the tenant allows it. There is no permanent deletion of a tenant from the tool.
