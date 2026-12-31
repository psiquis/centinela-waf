# Models: the brief of an alert and the review panel

Open Autonomous WAF decides without any model that there is an alert, and builds the rule without one. Models are optional: they give a second opinion on the alert and write its brief. If there is none, or if one fails, the alert has a brief all the same, written from the figures.

## What an alert goes through

1. **The engine** compares the window with the previous days, raises the alert and builds the rule. With the same data the result is always the same.
2. **The alert is stored** with the brief written from the figures. It is already in the console.
3. **Up to three reviewers** read the same summary at once, without seeing each other:

   | Role | Id | What it is asked |
   | --- | --- | --- |
   | Traffic analyst | `traffic` | Is this pattern an attack? |
   | Customer advocate | `advocate` | Is there an innocent explanation, and who would the rule hurt? |
   | Rule engineer | `rule` | Do the conditions isolate the excess? Is the collateral acceptable? Is one of the discarded alternatives better? |

4. **Their votes are combined** by arithmetic, not by a model.
5. **The report writer** (`writer`) turns the figures and the votes into the brief.
6. **Every figure is checked** against the summary. The brief that survives replaces the first one, and then the alert is notified.

### How votes are combined

- **Verdict**: what more than half of the votes say, among the reviewers that answered. With fewer than two answers, or without that majority, it is "unsure".
- **Confidence**: how far they agree, and how much the engine supports what they say. For "legitimate" the columns count the other way round.

  | | Engine: strong | medium | weak |
  | --- | --- | --- | --- |
  | They all say the same | high | medium | medium |
  | Some are unsure | medium | medium | low |
  | Some say the opposite | low | low | low |

  The engine is "strong" with a rule that covers at least 80% of the excess, an upper bound of collateral of 0.05% or less, at least three signals and at least half of the requests failing or probing. It is "medium" with a rule, or with three signals, and "weak" otherwise.
- **Advice against the rule**: the panel advises against it if the verdict is "legitimate", or if any reviewer rejects the rule. A rejection counts even if none of its reasons passes the check below: the alert then says so. The rule is still shown, but creating it from Open Autonomous WAF then takes two people: one approves it and another one creates it. **The panel can hold a rule back. It cannot approve one.** In a WAF where the rule is added by hand the advice is only a warning.
- **No opinion**: if there were reviewers and none answered, or the server stopped while they were reading, the rule also takes two people. With a model that is down and a single analyst, the way out is to copy the rule into the WAF by hand.

### Calibration

When a client has 30 alerts closed by a person, the vote of each reviewer starts to weigh between 0.5 (it never agreed with the decisions) and 1.5 (it always did), in a straight line. "Approved" and "handled elsewhere" count as attack; "legitimate" and "rejected" as legitimate, which is how the rest of the tool treats them. "Unsure" votes do not count, and a reviewer with fewer than 10 votes that do keeps a weight of 1. The counts are in the metrics, in plain numbers. No model is trained.

It is a simple measure and it has a bias: the analyst has read the opinion before deciding.

### The check of the figures

After each answer, every number in every sentence is looked for in the summary, allowing for the rounding it is written with ("42%" for 41.7), percentages written as fractions and the thousands separators of English and Spanish. Network numbers (AS64500), fingerprints, IP addresses and paths are looked for too, and so are the names of a few hosting networks (DigitalOcean, Hetzner, OVH, Linode, Vultr, the clouds of Oracle, Alibaba and Tencent, and Tor). A sentence with something that is not there is removed whole.

A sentence with a link, the name of a site, an e-mail address or something shaped like a command to run is removed whole too, both in the brief and in the reasons of the reviewers. The exception is a label of the summary, such as the path `/wp-login.php`. An answer of more than 64 KB is rejected, and of each text only the beginning is read. If the headline or "what changed" do not survive, the brief written from the figures stays.

What it does not check:

- whether the conclusion follows from the figures;
- whether a figure is given to the right thing: "88 addresses" passes if 88 is a figure of the summary;
- figures written in words ("three times", "ninety-nine percent");
- any other name of a network, a company or a country;
- advice in plain words ("it is safe to approve"), or an address or a command written in a way the check does not recognise.

### Time

Each reviewer has 80 seconds and an alert waits at most 120 for all of them and the writer (`timeout_seconds` and `budget_seconds`), and never longer than `service_timeout_seconds`. Who does not answer in time abstains. The panel runs inside the pass that found the alert, so the service it belongs to (and, with a single service or `workers = 1`, the whole pass) waits that long at most. The alert is visible from the beginning; its notification waits for the panel.

One server with one GPU answers the reviewers one after another even if they are asked at once. If they abstain because of the time, raise the budget (up to 240 seconds) or leave a role empty.

## What leaves your network

The full list, with notifications and WAF APIs, is in [data-leaving-the-network.md](data-leaving-the-network.md). For the models:

The summary has figures and labels from closed lists: percentages, counts, network numbers (ASN), names of known browsers and tools, methods, and the path prefixes written in your configuration. It has **no** IP address, full path, User-Agent, JA4 value (they go as `fingerprint_1`), domain, client name or note. A test fails if any of them reaches a prompt.

**The path prefixes go exactly as you write them.** `/acme-bank/login` tells the provider who the client is: use a shorter prefix, or leave that client without a model.

With Ollama on your own server nothing leaves at all. With any other provider, that summary does. To keep one client out, turn off the AI model on its page: its alerts keep the brief written from the figures.

xAI stores the answers for 30 days by default: Open Autonomous WAF asks it not to. Check the retention policy of each provider yourself.

## Providers

| Provider | Id | How strict JSON is asked for | Implemented from its documentation | Run against the real service |
| --- | --- | --- | --- | --- |
| Ollama | `ollama` | JSON schema in `format`, and in the prompt | Yes, 31 December 2026 | Only the single explanation of earlier versions, with a local Qwen. **Not the review panel** |
| Anthropic | `anthropic` | `output_config.format`, Messages API, version 2026-10-21 | Yes, 31 December 2026 | No |
| OpenAI | `openai` | `response_format` with a strict JSON schema, Chat Completions | Yes, 31 December 2026 | No |
| OpenRouter | `openrouter` | `response_format` with a strict JSON schema, only to those who enforce it, and in the prompt. If there is none, only in the prompt | Yes, 31 December 2026 | Once, on one alert, 31 December 2026 (see below). Not measured |
| xAI | `xai` | `text.format` with a JSON schema, Responses API | Yes, 31 December 2026 | No |
| DeepSeek | `deepseek` | JSON mode, with the schema in the prompt | Yes, 31 December 2026 | No |
| Any server that imitates Chat Completions | `openai_compatible` | JSON mode, with the schema in the prompt | There is no single document | No |

"Implemented from its documentation" means that automatic tests check the requests against what those pages say, with a server that imitates the answers. The addresses are in `src/oaw/llm.py`. An answer that is not valid is asked for once more, with the reason.

With OpenRouter one key reaches the models of many companies, written `vendor/model`. Whether the schema is enforced depends on the model and on who serves it. Your figures go to OpenRouter and to whoever serves the model: which ones may keep them is set in your OpenRouter account. Open Autonomous WAF does not send the optional headers that identify the application. With a compatible API that refuses JSON mode, the question is repeated without it.

**The review panel has been exercised once with real models and has not been measured.** On 31 December 2026 it was run through OpenRouter on one stored alert of a real site: the three reviewers answered in about 20 seconds, 3 of 3 said "attack" and the confidence was medium. Two of them pointed out on their own that the source network is shared and could be a tool of the owner. Earlier that day, during the live test, the panel had not answered at all, because the key entered was an OpenRouter management key and not an API key. The account is in [A real detection](real-detection.md). One run on one alert says that the pieces work together. It does not say how often the panel is right, how long it usually takes or how many sentences the check removes. The older measurements in [What is tested](testing-and-limits.md#by-kind-of-test) are of the single explanation that this panel replaces.

## Configuration

### One model for everything

```toml
[llm]
type = "ollama"        # ollama, anthropic or openai (any compatible API)
model = "qwen4:35b-a3b"
url = "http://127.0.0.1:11434"
```

The four roles use it. Three readings of the same model tend to make the same mistakes: different models are worth more than more votes.

`debate = true` and `judge` no longer exist and are an error. The debate (one model accusing, one defending and a judge) was removed: measured with Qwen4 35B on the simulated scenarios, it called a new version of an app an attack in 6 of 6 cases where a single opinion said "unsure", and took about 40 seconds instead of 10. With the same model in the three roles, the defence gave in and the judge took that as proof.

### A model for each role

```toml
[models.local]
provider = "ollama"
url = "http://127.0.0.1:11434"

[models.claude]
provider = "anthropic"
secret_env = "ANTHROPIC_API_KEY"

[agents]
traffic = { connection = "local", model = "qwen4:35b-a3b" }
advocate = { connection = "claude", model = "claude-opus-5-6" }
rule = { connection = "local", model = "qwen4:35b-a3b" }
writer = { connection = "claude", model = "claude-opus-5-6" }
timeout_seconds = 80   # each reviewer
budget_seconds = 120   # everything
```

Without a local model, with one key for all of them (`<vendor>/<model>` is the name as OpenRouter lists it):

```toml
[models.router]
provider = "openrouter"
secret_env = "OPENROUTER_API_KEY"

[agents]
traffic = { connection = "router", model = "<vendor>/<model>" }
advocate = { connection = "router", model = "<another vendor>/<model>" }
rule = { connection = "router", model = "<vendor>/<model>" }
writer = { connection = "router", model = "<vendor>/<model>" }
```

Any other service that imitates the API of OpenAI is `provider = "openai_compatible"` with its `url`, which usually ends in `/v1`.

A connection takes `provider`, `url` (each provider has its own by default, except `openai_compatible`), `secret_env`, `ca`, `allow_http` and `effort` (`low`, `medium` or `high`, for Anthropic and OpenAI). `model` is free text. A role that is left out does not vote; without a writer, the brief is the one written from the figures. With `[llm]` as well, the roles that are not in `[agents]` use it, and its connection is called `llm`.

With only one reviewer the verdict is always "unsure": at least two have to answer.

### On a server with several clients

An administrator can also add connections and assign the roles in the console. They belong to the server, not to a client. What is assigned there wins over the file, until it is reset. The keys go to `secrets.env` as `OAW_MODEL_<CONNECTION>`. A connection entered in the console cannot reach an internal address, such as an Ollama in your network, unless `[network] allowed` lists it. Every change asks for your password again, is in the audit log and is told to the global channels. Users who are not administrators see that a reviewer did not answer, but not the name of its connection or of its server.

### Checking and measuring

```bash
oaw -c oaw.toml check                              # asks every agent about a made-up alert
oaw -c oaw.toml evaluate --explanations            # the simulated scenarios, with your models
oaw -c oaw.toml evaluate --explanations --repetitions 10 --language es
```

`evaluate --explanations` reports how many briefs were valid, how many had no sentence removed, how many sentences were removed, how often the verdict was the expected one or the opposite one, and the median time, in total and per role. The scenarios are eight, written by whoever wrote the engine: they are good for comparing two configurations, not for knowing how often the panel is right with real traffic.

## Compared with Cloudflare

The idea of several independent models that vote comes from [Autonomous WAF](https://blog.cloudflare.com/autonomous-waf/), of Cloudflare. What its article describes and what this project does are not equivalent:

| | Cloudflare, according to its article | Open Autonomous WAF |
| --- | --- | --- |
| First filter | Heuristics against the history of the zone, and then a machine learning model that scores them | Statistics against the history of the service |
| Reviewers | Independent language models | Up to three roles, with the models you choose |
| Combining the votes | A second machine learning model | The table above, with weights from the decisions of your analysts |
| Text | Another language model | Another role, with every figure checked, or a template |
| Measured on | An internal benchmark of labelled traffic: about 96% precision for high and critical alerts, and about half of the attacks found | **No benchmark.** Simulated scenarios and one real week of one site |

There is no figure here to compare with theirs, and none should be inferred.
