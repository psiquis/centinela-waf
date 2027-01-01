# Local mode: one machine, one person

Local mode is for one person or a small team that watches a few websites from one machine. There are no users or roles: whoever can run `oaw` decides. For several clients and analysts, use the [SOC server](soc.md). The engine is the same in both.

There are two ways to run it: the local panel, a page in your browser with a wizard, and the command line with a configuration file.

## The local panel

```bash
oaw panel --demo     # a simulated account and three domains, each with a different attack
oaw panel            # your own Cloudflare
```

The wizard has four steps:

1. **WAF and domains.** Choose your WAF. With Cloudflare, paste an API token and choose one domain, several or all of them. `Zone > Zone > Read` and `Zone > Analytics > Read` are enough to read.
2. **Where the logs come from.** Splunk, OpenSearch or Wazuh, Cortex XSIAM, or the API of the WAF itself where it has one that fits ([log sources](log-sources.md)): Cloudflare analytics if you have no SIEM.
3. **Model.** No model, Qwen locally with Ollama, Claude through its API (default `claude-opus-5-6`), or both: Qwen reviews the traffic and the rule, Claude argues for the customers and writes the brief. See [models.md](models.md).
4. **Final settings.** Your sensitive paths, and whether the rule is to be created in Cloudflare when you approve it.

It then learns from the last 7 days and starts watching. It leaves the configuration in `oaw.toml` and the keys in `secrets.env`, readable only by your user. The panel listens only on your machine. If it runs on a server, open a tunnel with `ssh -L 8765:127.0.0.1:8765 server`.

**Cloudflare is the only WAF it can create rules in**, and only if you enable it and approve each one. For the other nine the rule is generated for you to apply by hand: see [what OAW does with each WAF](configuration.md#wafs-what-oaw-does-with-each).

The panel is in English and Spanish: choose in the header, or add `?lang=es` to the address. The command line is in English. Briefs and notifications are written in the `language` of the configuration (`en` by default, or `es`).

### Which model to choose

| Option | For | Against |
| --- | --- | --- |
| No model | Nothing to install, nothing leaves your network | The brief is written from the figures, with no second opinion |
| Qwen, local | Nothing leaves your network, no cost per use | You need a capable machine |
| Claude through the API | No hardware of your own | Cost per alert, and the summary of each alert leaves your network |
| Both | Two different models disagree more usefully than one model asked twice | Two pieces to maintain |

None of these options has been measured against the others. What a model receives is in [What leaves your network](data-leaving-the-network.md), and how the reviewers vote is in [models.md](models.md).

## With a configuration file

For a server, a container or several services at once.

**1. Configure.** Start from [`examples/oaw.toml`](../examples/oaw.toml) (Splunk), [`opensearch.toml`](../examples/opensearch.toml) or [`xsiam.toml`](../examples/xsiam.toml). What matters most is `paths` and `sensitive_paths`: without them it cannot tell an abuse of your login page apart. `oaw paths --service shop` suggests prefixes. The other keys are in the [configuration reference](configuration.md).

**2. Check** the connection, the fields and the model:

```bash
export SPLUNK_TOKEN=... TEAMS_WEBHOOK=...
oaw -c oaw.toml check
```

**3. Load the history.** If you skip this step it gives no opinion until it has gathered six days:

```bash
oaw -c oaw.toml backfill
```

**4. Run:**

```bash
oaw -c oaw.toml run --loop      # or without --loop, from cron
```

With Docker: `cp .env.example .env`, leave your `oaw.toml` in the folder and run `docker compose up -d`. The history is loaded with `docker compose run --rm oaw backfill`. For systemd there is a [unit](../examples/systemd/oaw.service). `oaw health` exits with an error if some service falls behind.

## Day to day

```bash
oaw proposals --status pending
oaw proposals --json | python -m json.tool --json-lines      # one JSON object per line, same fields as above
oaw show 08793283                                   # reason, evidence and rule
oaw show 08793283 --rule-only > rule.json
oaw approve 08793283 --person ana --reason "confirmed scanner"
# a rule that reaches a network whose addresses unrelated people share (WARP, iCloud Private Relay) asks for this
oaw approve 08793283 --person ana --reason "confirmed scanner" --confirm-shared-network
oaw legitimate 08793283 --person ana --reason "it is our supplier"
oaw handled-elsewhere 08793283 --person ana --reason "IP blocked at the load balancer"
oaw mark-applied 08793283 --person ana --reason "rule added in Akamai" --ticket CHG-1042
oaw deployment --service shop --hours 4 --person ana --reason "app 9.0"
oaw report                                          # hit rate according to the reviews
```

- **Approve** does not touch the WAF. It records the decision, sets a 24-hour expiry (`expiry_hours`, or `--hours`) and notifies when it is due. With `--apply`, and only with `allow_apply = true` both in `[cloudflare]` and in the service, it also creates the rule in Cloudflare and withdraws it on expiry.
- **Legitimate** returns that traffic to the baseline. `reject` does the same. **Handled elsewhere** closes it as an attack solved without the rule, and it does not return to the baseline.
- **Mark applied** or **withdrawn** records what you have done by hand in a WAF that Open Autonomous WAF does not write to.
- **Deployment** is for release days. A brand-new fingerprint has zero impact on the history and may still be your app.
- `--person` is free text and is not checked: on the command line the access control is that of the machine.

`oaw --help` and `oaw <command> --help` list every option.
