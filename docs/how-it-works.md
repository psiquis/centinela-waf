# How it decides

The detection is statistical and always gives the same result with the same data. No model takes part in raising an alert or in building a rule. The code is in `src/oaw/engine.py`; a picture of the whole is in [architecture.md](architecture.md).

## The seven steps

1. **Reads** the last 10-minute window (`window_minutes`). If it arrives incomplete, it does not decide.
2. **Detects** which values of JA4, ASN, User-Agent, method or path have grown compared with the week, with the same time of day and, with 14 days of history or more (`min_weekday_days`), with the same day of the week (Cohen's h).
3. **Checks behavior.** Two signals are needed, at least one of them hostile: many errors, probing for paths that do not exist, or insistence on a sensitive path.
4. **Builds** every combination of one to five conditions that your WAF can express. It never uses the IP address.
5. **Replays** each against the history. Those that survive touch at most 0.1% (Wilson upper bound, on the whole history and on each half by alternate days) and explain at least half of the total excess of the window. If none gets there alone, it proposes up to three that do together.
6. **Stays quiet** about rules if none is left. It reports the attack, without a rule.
7. **Explains.** The alert gets a brief written from the figures. If you have configured models, up to three reviewers read a summary of the alert, vote, and a writer turns figures and votes into the brief. They can hold the rule back, but not write it or approve it: see [models.md](models.md).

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

- It assumes every request is independent of the others. They are not: they arrive by session, tenant and hour.
- With sampled data (Cloudflare analytics, the F5 Distributed Cloud API) the counts are already estimates.
- The rule is chosen among thousands of combinations with the same history, without correcting for multiple comparisons.
- Looking at each half of the history discards rules that only look harmless on the whole. It is not out-of-sample validation: both halves take part in the choice.

What the engine misses, and how it has been measured, is in [What is tested and known limits](testing-and-limits.md).
