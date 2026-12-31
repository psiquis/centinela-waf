# Good first issues

Sixteen small tasks, each under about an hour and with no design decision to take. They are written here so that the maintainer can open them as issues with the `good first issue` label, and so that a newcomer can pick one before that happens: say so in an issue first, so that two people do not do the same one.

The ones that the 0.9.1 release already closed are marked, and kept for the record.

| # | Title | What to do | State |
| --- | --- | --- | --- |
| 1 | List all ten WAF ids in `examples/oaw.toml` | The comment next to `waf =` named five. Copy the ids from `oaw demo --help` | Done in 0.9.1 |
| 2 | Add help text to the global CLI options | `-c/--config` and `-v/--verbose` showed no description in `oaw --help` | Done in 0.9.1 |
| 3 | Add help text to `--person`, `--reason`, `--hours`, `--listen`, `--port`, `--since` | They were blank in `oaw approve --help`, `oaw server --help` and `oaw export --help` | Done in 0.9.1, with a test that fails on any option without help |
| 4 | Fix the hint printed after a proposal | It said `oaw approve ID or oaw reject ID`; both need `--person` and `--reason` | Done in 0.9.1 |
| 5 | Use one Cloudflare console path | `docs/soc.md` said "Security > WAF > Custom rules", the product text (`src/oaw/messages.py`) says "Security > Security rules" | Done in 0.9.1 |
| 6 | Use one example model name | `examples/soc.toml` said `qwen3:30b`, everything else `qwen4:35b-a3b` | Done in 0.9.1 |
| 7 | Add trove classifiers | `pyproject.toml` lacks Development Status, License, the Python versions that CI tests and Intended Audience | Open |
| 8 | Delete unreferenced images | Screenshots under `docs/` that no page links to | Done in 0.9.1 |
| 9 | Add an nginx example | The equivalent of `examples/Caddyfile`, following "Deployment with TLS" in `docs/soc.md` | Done in 0.9.1 (`examples/nginx/oaw.conf`). Still open: run it and report |
| 10 | Add "panel" and "console" to the glossary | `docs/GLOSSARY.md` defined neither | Done in 0.9.1 |
| 11 | Add `--json` to `oaw proposals` | Its output is text only; `oaw export` gives JSON but needs `--since` | Open |
| 12 | Verify one rule in your WAF | Run `oaw demo --waf <id>`, paste the rule into a test policy and report with the "WAF verification" issue template. No code | Open, once per WAF |
| 13 | Verify the F5 Distributed Cloud rule | Follow [verify-a-waf.md](verify-a-waf.md#f5-distributed-cloud) in a test namespace, without attaching the policy: is `log_rule_evaluation` kept, is `challenge_action` asked for? No code | Open |
| 14 | Verify the Akamai rule and look at its Path condition | Follow [verify-a-waf.md](verify-a-waf.md#akamai-app--api-protector) on a test configuration, with no action and no activation. No code | Open |
| 15 | Verify the Imperva filter | Follow [verify-a-waf.md](verify-a-waf.md#imperva-cloud-waf) on a test site with the alert action. No code | Open |
| 16 | Find out what Azure Front Door compares in `RequestUri` | Follow [verify-a-waf.md](verify-a-waf.md#azure-front-door-the-path): two `Log` rules on a test policy and two requests. No code | Open |

## More of the same size

- Run `examples/nginx/oaw.conf` in front of a server started with `--behind-proxy` and report what had to change.
- Start the Compose deployment of [`docs/soc.md`](soc.md#with-docker-compose) end to end (build, first user, login through the proxy, backup) and report. It has never been started by the project.
- Import [`examples/integrations/n8n/oaw-alerts.workflow.json`](../examples/integrations/n8n/README.md) into a running n8n, point a `webhook` channel at it and report what had to change. It has never been tried against n8n.
- Follow the [Cortex XSOAR example](../examples/integrations/xsoar/README.md) on a real XSOAR and report, above all its "What to verify" list.
- Sweep the documentation for "panel" and "console" used against the [glossary](GLOSSARY.md).
- Rename `users remove` and `tenants remove` to `disable`, keeping the old name as an alias: neither deletes anything.

## For the maintainer: labels

GitHub drops, without saying so, a label that an issue template names and the repository does not have. These do not exist yet:

```bash
gh label create waf --description "A WAF dialect or its verification"
gh label create log-source --description "A SIEM or vendor log API"
gh label create console --description "SOC console or local panel"
gh label create detection --description "Engine, signals, thresholds"
gh label create integration --description "Notifications, webhook, API"
gh label create breaking --description "Needs an upgrade note"
```

Once `waf` exists, add `labels: [waf]` back to `.github/ISSUE_TEMPLATE/waf_verification.yml`. `.github/release.yml` already groups the release notes by these labels.
