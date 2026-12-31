# What is tested, what is not, and known limits

Read this before trusting an alert. The short version: the engine has been measured on simulated traffic written by its own author and on one real week of one site; only Cloudflare has been tried against the real product; the review panel has been exercised once.

## What is tested and what is not

`oaw evaluate` measures the engine with simulated traffic. These are the results, with 60 repetitions per scenario. They are the same with the conditions of Cloudflare and with those of Akamai:

| Scenario | Decision |
| --- | --- |
| Scanner, agent rotating IP addresses, password reset abuse, document theft | Alert with a rule, 60 of 60 in each |
| Attacker copying the fingerprint, network and browser of your users | Alert without a rule, 60 of 60 |
| Normal traffic, marketing campaign, new version of the app | No rule proposed in 180 windows. The campaign, which triples the traffic, raises a volume alert in 30 of its 60 |

Read the table knowing how easy the simulator is: its legitimate traffic has 4 JA4 fingerprints and 5 networks, and each of those four attacks brings a fingerprint or network the visitors do not have, with 20 to 50% of the requests of the window.

The rules covered all the simulated hostile traffic and touched no legitimate traffic in the next window. **These are clean attacks in a simulator written by whoever wrote the engine. With real traffic the numbers will be worse.**

`oaw evaluate` also includes hard cases, and several turn out badly. They are in [What it does not detect](soc.md#what-it-does-not-detect).

### A real week

Between 22 and 29 December 2026 we ran the traffic of ciberseguridad.blog, read from Cloudflare analytics, through the engine: about 298,000 requests in 1,008 windows, each against its previous 7 days, with Qwen4 35B and without JA4. The classification was done afterwards, by looking at the requested paths.

| What was behind it | First pass | After fixing the 429 |
| --- | --- | --- |
| Search for secrets and admin panels (`.env`, backups, `.php`) | 24 | 26 |
| Exploration of the content manager | 8 | 13 |
| Crawlers reading articles fast | 18 | 0 |
| Others, almost all with an "unsure" verdict | 16 | 16 |
| **Total alerts** | **66** | **55** |

- **The fault it uncovered.** The engine counted as an error of the attacker the 429 with which Cloudflare was slowing the crawlers down. It is fixed, and the improvement was measured on the same data, so it is no independent proof.
- **Only 5 alerts carried a rule.** Without JA4 it is hard to separate a scanner from the rest of its network. In 42 of the 55, almost everything came from a single IP address, where a rate limit fits better. Open Autonomous WAF now says so.
- **The rules arrived late.** In the 24 hours after each proposal, the five together would have touched one request. A short scan is over before anyone approves anything. The value is in long campaigns.

### One live test

On 31 December 2026 an AI pentesting tool was pointed at the same site with OAW watching. The account, with what the review panel said when it was run afterwards, is in [A real detection](real-detection.md). It is one case.

### By kind of test

- **Tested automatically:** the OpenSearch connector against a real server, the AWS rule against the botocore schema, the Azure names against its SDK, and that the Cloudflare and AWS rules select the same requests that were replayed.
- **Tested by hand:** reading from Cloudflare with a real domain.
- **The models, measured only in an earlier form.** With Qwen4 35B on Ollama, the single explanation of 0.4.0 recognized 15 of 15 simulated attacks, at about 9 seconds per alert on a home PC, with the Spanish prompts of that version. That feature was replaced by the review panel, so the figure says nothing about the panel.
- **The review panel, exercised once.** One stored alert, three reviewers through OpenRouter, on 31 December 2026: see [A real detection](real-detection.md). How often the panel is right, how long it takes and how many sentences the check removes have not been measured. `oaw evaluate --explanations` measures your own models on the simulated scenarios.
- **The console:** `tests/soc_walkthrough.py` drives the SOC server, the local panel (both in demo mode) and the static demo in Chromium, in both languages, at 1440 and 390 px. It is run by hand, not in continuous integration.
- **Barely tested against the real product:** creating and withdrawing rules in Cloudflare. It was done once, on one zone: a `managed_challenge` rule, added after the two existing custom rules and withdrawn seconds later by closing the alert. Not seen for real: the rule matching traffic, withdrawal on expiry, the `log` action of Enterprise plans.
- **Not tested against the real product:** the Splunk and XSIAM connectors and the three vendor log APIs (AWS CloudWatch Logs, Azure Log Analytics, F5 Distributed Cloud), all tested against a server that imitates their API; the Teams and Slack notifications; the Cortex XSOAR and n8n examples of `examples/integrations/` (their signature code is run by the tests, outside those products); and applying the rules in any WAF other than the single Cloudflare test. The console paths of "Deploy to" were written from product knowledge and have not been checked in those consoles.
- **Not tested at all:** other browsers than Chromium, screen readers, physical phones, and the console with hundreds of clients or thousands of alerts.

Start with a month in silence, without applying anything, and look at `oaw report`.

### What continuous integration runs

On every pull request, on every push to `main` and once a week (`.github/workflows/`). `python tools/ci_local.py` runs the same commands on your machine.

| Job | What it checks |
|---|---|
| `tests` | `ruff`, `mypy` and the tests in parallel (`pytest -n auto`) with at least 90% coverage, on Python 3.11, 3.12 and 3.13. The coverage report is kept as an artifact. |
| `wheel` | The wheel, installed in a clean environment outside the repository, serves the console and runs the demo. |
| `opensearch` | The OpenSearch connector against a real server. |
| `image` | The image builds and runs the demo with a read-only file system, no capabilities and no network. |
| `compose` | The `server` service of `compose.yaml` starts as it is written there (user, networks, limits, read-only file system) with simulated tenants, answers `/api/health` and serves the console. The proxy is not started: it needs a public name. The job was written without a Docker daemon at hand: until it has been seen green it is unproven, and it does not block a pull request (`continue-on-error`). |
| `audit` | `pip-audit` on what the wheel installs. The development tools are not audited. |

Code scanning (CodeQL on the Python code, the JavaScript and the workflows) runs through the default setup of the repository in GitHub, not through a workflow of ours: there is no file for it in `.github/workflows/`, and adding one would conflict with that setup. `main` requires the `tests`, `wheel`, `opensearch` and `image` jobs by name, so they are not to be renamed.

The tests do not measure seconds of the wall clock: the waits after wrong passwords and the 30-second step of the second factor are tested with the clock of the program stopped, the time limits by the order in which things happen, and "it is linear" by comparing two sizes of input in processor time. They were run ten times in a row on a machine with every processor busy.

The tests marked as expected failures are gaps that are known and not closed. Each mark is strict and covers one case, so the list is exact (`pytest -rx` prints it):

- A reviewer's reason that is one endless chain of labels (`a.a.a...`) is cut to its beginning instead of being removed.
- A sentence with an address and no full stop is removed together with the sentence after it.
- A domain with its dot between backticks (``evil`.`com``) is not removed: it stays as `evil. com`.
- [soc.md](soc.md) does not say that a connection must not be removed to add it again.
- `oaw backup` creates the folders of a destination that does not exist instead of refusing it.

## Known limits

- **Slow attacks.** Below 3 or 4% of the traffic of the window it does not see them. You can define the same service twice, with `window_minutes = 10` and with `360`.
- **Poisoned baseline.** Whoever injects traffic with their own fingerprint during the previous week makes the rule worse or impossible.
- **Sampled data.** Cloudflare analytics are estimates: fine for trying it out, not for serious decisions. Use the full log.
- **Size.** Each window is loaded in memory: 500,000 records by default (`max_events`), 1,000,000 at most. Group in the query, as in the Splunk example.
- **Attacks without a rule.** Their traffic goes into the baseline, so a scanner that returns every day is harder to isolate.
- **Time of day and weekday are UTC.** "The same hour" and "the same day of the week" are computed in UTC. After a daylight saving change, a site that follows local time is compared with the neighbouring hour until the history catches up.
- **Encoded paths.** The path is compared as it is in the log. If your WAF normalizes it before evaluating, the result may differ.
- **Attacks that look like visitors, and other hard cases.** The hard cases of `oaw evaluate`, with their results, are in [What it does not detect](soc.md#what-it-does-not-detect). The limits of the server are in [the operations guide](soc.md#known-limits).
