# Open Autonomous WAF alerts in n8n

[`oaw-alerts.workflow.json`](oaw-alerts.workflow.json) is a workflow to import (Workflows > Import from File):

```
OAW webhook -> Verify signature -> Accepted (204) -> Drop repeats -> Follow-up of an alert?
 (raw body)    (Code node)                           (delivery)       yes -> Slack follow-up (placeholder)
                                                                      no  -> High priority or rule proposed?
                                                                               yes -> Slack (placeholder)
                                                                               no  -> Email (placeholder)
```

**Tried once, on 1 January 2027, with n8n 3.7.9:** the file imports; n8n does not publish the workflow until the Slack and email placeholders are replaced by nodes with credentials (the trial used empty nodes in their place, so **sending to Slack or email has not been tested**). Three alerts of the demo passed the signature check and took the high priority branch, and a forged signature was refused. What the project tests on every change: that the file is valid JSON with the nodes connected as above, that the code of the "Verify signature" node, run with Node.js outside n8n with a body and headers the server really sent, accepts a good signature and refuses a bad key, a changed body, an old date and missing headers, and that the code of "Drop repeats" lets a `delivery` through once. The node versions and parameters were written from knowledge of n8n 1.x; if the import complains about a node, create that node by hand with the settings below.

## Setting it up

1. Give n8n the signing key of the channel in its environment: `OAW_WEBHOOK_KEY`. On a self-hosted n8n, also `NODE_FUNCTION_ALLOW_BUILTIN=crypto`, so that the Code node can load `crypto`.
2. Import the workflow. Put your own Slack and email nodes, with your credentials, where the placeholders are: the file carries none.
3. Activate (publish) it and copy the **production** URL of the "OAW webhook" node.
4. In Open Autonomous WAF add a channel of type `webhook` with that address and the same signing key (`[[notifications]]` in the file, or the client page in SOC mode). If n8n is on a private network and the server is in SOC mode, its name or network has to be in `[network] allowed`.

## What to check when you try it

- **The raw body.** The signature is over the bytes received, so the Webhook node has the option "Raw Body" on and the Code node reads them with `this.helpers.getBinaryDataBuffer(0, 'data')`. If your version puts the raw body under another binary property, change that name. Verifying over `$json.body` does not work: it has been parsed.
- **The key.** The Code node reads `$env.OAW_WEBHOOK_KEY`. Some installations block access to the environment from nodes (`N8N_BLOCK_ENV_ACCESS_IN_NODE`), and a hosted n8n may not let you set environment variables at all. There, keep the key somewhere your edition allows and change that one line. Do not paste the key into the workflow if the workflow is exported or shared.
- **Header names.** n8n gives them in lower case (`x-oaw-date`, `x-oaw-signature`), and the node expects that.
- **The answer.** "Accepted" answers 204 once the signature is good, before Slack or email run, so a failure of those is not sent again by the server. If the signature is bad the Code node fails and n8n answers with an error: Open Autonomous WAF then retries with growing waits and shows the channel as failing, which is what you want when the key is wrong on one side.
- **Repeats.** Delivery is at least once. "Drop repeats" remembers each `delivery` for 8 days in the static data of the workflow, which n8n saves for active workflows only, and not when you run it by hand. Two executions at the very same moment could both let one through: if that matters, use a database node with a unique key on `delivery`.

## Routing by event

"Follow-up of an alert?" separates what happens to an alert after it was told (`alert.reviewed`, `alert.approved`, `alert.closed`, `rule.applied`, `rule.withdrawn`) from everything else. The channel only sends those if its `events` name them: see [notifications.md](../../../docs/notifications.md#what-each-channel-receives). Add IF or Switch branches on `$json.event`, and use `how` (in `alert.closed`) and `by` (in `rule.applied` and `rule.withdrawn`).

## The condition

The IF node sends to Slack what has `priority` 1 or a rule to decide on (`decision` is `alert_with_rule`), and everything else, the notices about the server included, to email. The fields to build your own conditions on are in [the contract](../../../docs/webhook.md): `event`, `tenant`, `service`, `priority`, `decision`, `status`.

`title` and `detail` are text for people. `brief` and `panel` can hold text a model wrote: send it as plain text. The Slack placeholder turns `mrkdwn` off for that reason.
