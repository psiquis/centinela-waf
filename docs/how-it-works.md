# How it decides

The detection is statistical and always gives the same result with the same data. No model takes part in raising an alert or in building a rule. The code is in `src/oaw/engine.py`; a picture of the whole is in [architecture.md](architecture.md).

## The seven steps

1. **Reads** the last 10-minute window (`window_minutes`). If it arrives incomplete, it does not decide.
2. **Detects** which values of JA4, ASN, User-Agent, method or path have grown compared with the week, with the same time of day and, with 14 days of history or more (`min_weekday_days`), with the same day of the week (Cohen's h). The default history is 7 days (`baseline_days`), so the weekday is not compared unless you raise it.
3. **Checks behavior.** Two signals are needed, at least one of them hostile: many errors, probing for paths that do not exist, or insistence on a sensitive path.
4. **Builds** every combination of one to five conditions that your WAF can express. It never uses the IP address.
5. **Replays** each against the history. Those that survive touch at most 0.1% (Wilson upper bound) and explain at least half of the total excess of the window. A group that fails, looks for paths the site does not have and is not sent by one network may instead explain half of the 4xx in excess: the excess in requests adds up the bursts of ordinary clients, and an attack is often a small part of it. The alert says which of the two it was. If none gets there alone, it proposes up to three that do together. The rule is chosen on the history without its last day (`holdout_days`) and then has to stay under 0.1% on that day too. A history too short for both parts to say something is checked whole and by alternate days instead.
6. **Stays quiet** about rules if none is left. It reports the attack, without a rule. It also holds a rule back when the combination was never seen and, on that site, traffic never seen in those fields is common (`max_novelty`, 1%), and when a client never seen on the usual networks fails without probing or insisting on a sensitive path, which is what a new version of an app looks like.
7. **Explains.** The alert gets a brief written from the figures. If you have configured models, up to three reviewers read a summary of the alert, vote, and a writer turns figures and votes into the brief. They can hold the rule back, but not write it or approve it: see [models.md](models.md).

## Besides the rule

- **Rate limit first.** If almost everything comes from very few addresses (`few_clients`, 5, or one address with 90%), the brief says to limit the requests per address first, and the rule second. It needs addresses in the log.
- **Within the network.** For a rule that comes from one network, the brief says how much of what that network sent in the history the rule matches, and whether any other condition sets it apart. The 0.1% limit is over the whole site: a rule can be under it and still reach most of the users of a network that sends little.
- **Shared exits.** For AS13335, AS36183 and AS54113 (VPNs and private relays, sources in `src/oaw/networks.py`) the brief warns that unrelated people arrive through the same addresses. This is a warning: the rule is still proposed.

- **How far the evidence goes.** Every rule carries an advice level, `observe`, `challenge` or `block`, with the reasons for it. `block` is only advised for a group that probes or insists on a sensitive path, with three signals and half of its requests failing, from more addresses than a limit per address would stop, on unsampled input, and either from several networks or on a combination the history has seen. A shared exit, or a group that only fails, stays at `observe`. It is advice: the action is chosen by a person among those the WAF offers. How the levels came out is in [testing and limits](testing-and-limits.md#the-advice-level).
- **Other rules to choose from.** When there is one, the alert also stores a narrower rule (more conditions, less of the history matched) and a wider one (fewer conditions, at least 5 points more covered). Both passed the same bound, the same day kept apart and the same guards as the proposed rule. Most alerts have neither.
- **A second group.** The engine asks how one group behaves: the largest change of the window. `focus_groups = 2` asks the next one too when the first is not hostile, which finds more attacks on small bursty sites and, on one of three seeds, nearly doubled the rules against new legitimate traffic. It is off.

## The volume signal

It also compares the **volume** with the same time on other days: requests or failures of a sensitive path, or the total. If it has multiplied by `volume_factor` (3), there are at least `min_volume_excess` (300) extra requests and it is above the 95th percentile, it raises an alert. That signal **never proposes a rule**. It needs at least 12 windows of that time of day.

## What does not count

What the WAF had already stopped does not count. **Known actors** (an integration, a crawler, the scanner you hired) are left out of the analysis and no rule touches them. They are recorded in the local panel, in the SOC console or in the configuration:

```toml
[[services.shop.known_actors]]
asn = 64600            # or ua = "...", or both
note = "billing integration"
expires = 2027-06-30   # optional in the file; required from the console, at most 180 days ahead
```

A known actor is an open door: whoever comes from that network or carries that text raises no alert. Give it an expiry date and be specific.

A **deployment window** (`oaw deployment`, or the page of the service) is for release days: while it lasts there are alerts, but no rules.

## What the 0.1% limit means

The Wilson bound is an optimistic estimate, not a guarantee:

- It assumes every request is independent of the others. They are not: a client matches a rule with all its requests or with none. `cluster_cap` takes part of that off the history; it is off by default (1).
- A combination that never appeared passes it with any history of a few thousand requests. The brief then says it has no history, which is not the same as being harmless.
- Cloudflare analytics is sampled when there is much traffic. The bound is computed on the requests really observed (`avg.sampleInterval`), not on the scaled counts, and a scaled count needs `min_observed` (5) of them. The records of the F5 Distributed Cloud API are already a sample and are counted as they come.
- The rule is chosen among the combinations of the shifted values, without correcting for multiple comparisons. The held-out day is one real check, and a small one.

What the engine misses, and how it has been measured, is in [What is tested and known limits](testing-and-limits.md).
