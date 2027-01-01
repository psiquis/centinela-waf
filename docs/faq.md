# Frequently asked questions

## Is it a WAF?

No. It does not sit in front of your website and it inspects no request as it arrives. It reads the logs your WAF or SIEM already keeps, and proposes rules for the WAF you already have. Without a WAF there is nowhere to put the rule.

## Does it block traffic on its own?

No. Every rule needs a person to approve it. For nine of the ten WAFs, Open Autonomous WAF (OAW) only writes the rule and a person pastes it. For Cloudflare it can create the rule after the approval, if that is enabled in the server configuration, in the service and in the token. Even then the default action only logs, and on a server anything visitors would notice needs two people. See [Creating the rule in Cloudflare](configuration.md#creating-the-rule-in-cloudflare).

## Can it apply rules automatically, with nobody approving?

No, and there is no setting for it. The name comes from the Cloudflare feature that inspired it; here the person in the loop is the design, not an option.

## Do I need an LLM?

No. Detection, the rule and its replay against your history use statistics only, and give the same result with the same data. Without a model each alert has a brief written from the figures. With models, up to three reviewers give a second opinion and can hold a rule back; they cannot write or approve one. See [models.md](models.md).

## What does the model see?

A summary of figures and labels: percentages, counts, network numbers, names of browsers and tools from a closed list, methods and the path prefixes written in your configuration. No IP address, full path, User-Agent, JA4 value, domain or client name. With Ollama on your own machine nothing leaves it. The complete list, with what notifications carry, is in [What leaves your network](data-leaving-the-network.md).

## How long until the first alert?

It needs history first: by default 6 of the last 7 days. `oaw backfill` (or the server, in the background, when you add a service) loads it from your log source, so with a SIEM that keeps a week of logs it can start the same day. Without that, it waits until it has gathered them. The volume signal needs at least 12 windows of the same time of day.

## Why did my alert come without a rule?

Because no rule passed the replay: every candidate either touched more than 0.1% of your past traffic or explained less than half of the excess. It happens most with a source or a WAF without JA4 and ASN, with an attacker inside a network your visitors also use, and with volume alerts, which never carry a rule. The alert says which was the case. When almost everything comes from one address, a rate limit in the WAF fits better than a rule.

## Do I need JA4?

No, but rules are much easier to find with it. Without JA4 it is hard to separate a scanner from the rest of its network: in the real week we analyzed without it, 5 of 55 alerts carried a rule ([details](testing-and-limits.md#a-real-week)). In Cloudflare, JA4 needs Bot Management on an Enterprise plan.

## Which WAFs and log sources have been tried for real?

Cloudflare: reading analytics from a real domain, and one rule created and withdrawn. OpenSearch: a real server in continuous integration. Everything else, including the other nine WAFs, Splunk, XSIAM and the AWS, Azure and F5 log APIs, is implemented from vendor documentation and tested against imitations. See [What is tested](testing-and-limits.md).

## Does reading the logs cost money?

It can. With the AWS source, AWS bills each Logs Insights query by the data it scans, and OAW queries every window. Azure bills the ingestion of the logs into the workspace. A SIEM query every ten minutes also counts against whatever your SIEM licence meters. See [log-sources.md](log-sources.md).

## How do I connect a SOAR, n8n or a ticketing tool?

In two directions. Outgoing: add a channel of type `webhook` with the address of your tool and a signing key. Each alert arrives as JSON with a versioned body, described field by field in [the webhook contract](webhook.md), with the signature check in Python and JavaScript. Incoming: when the playbook wants to read the alert again, add a note or close it, it calls the [HTTP API](api.md) with an API token.

There are starting points in [`examples/integrations/`](../examples/integrations/) for Cortex XSOAR (mapping, classifier, playbook outline), n8n (a workflow to import) and a script that checks the signature. The signature code is run by the tests. The n8n one has been tried once, without sending to Slack or email, and the XSOAR one has not been tried against the product, so expect to adjust them. The webhook tells you about new alerts, reminders and expired rules; it does not yet send an event when somebody approves or closes an alert, so read that from the API.

## Is there an API?

Yes. The console talks to the server through `/api/...`, and the same routes are open to your tools with a token: `Authorization: Bearer oaw_...`. Each user creates tokens for themselves in the console, under "Change my password". A token is `read` or `decide`, expires, acts as its owner (same clients, same dual approval) and never administers. It never creates or withdraws a rule in a WAF: it approves, and a person creates the rule. The routes, limits and one example of each are in [api.md](api.md). There is no versioned prefix and no OpenAPI document yet: fields may be added in any release.

## Is there MFA or single sign-on?

There is an optional second factor: TOTP with an authenticator app and ten recovery codes, which each user turns on for their own account. It cannot be made mandatory, and the list of users does not show who has it. A lost device is solved with a recovery code or with `oaw users totp-reset NAME`. There is no single sign-on: users and passwords are local to the server, and OpenID Connect is on the [roadmap](../ROADMAP.md). What the second factor does and does not protect is in [SECURITY.md](../SECURITY.md#what-it-does-not-protect-and-what-is-assumed).

## Which browsers does the console support?

It has been driven in Chromium only, at desktop and phone widths. Other browsers, screen readers and physical phones have not been tested.
