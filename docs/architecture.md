# Architecture

One Python process, the standard library plus numpy, and one SQLite file. The same engine runs in local mode (`oaw run`, `oaw panel`) and in the SOC server (`oaw server`).

## From a log to a rule in a WAF

```mermaid
flowchart LR
    subgraph src["Log sources (read only)"]
        siem["SIEM: Splunk, OpenSearch,<br/>Cortex XSIAM"]
        wafapi["WAF's own API: Cloudflare analytics,<br/>AWS, Azure, F5 XC logs"]
        file["File of JSON lines<br/>(local mode)"]
    end

    subgraph oaw["Open Autonomous WAF (one process)"]
        watcher["Watcher<br/>one pass per window"]
        engine["Engine<br/>detect, build rule, replay on history"]
        store[("Store<br/>SQLite: history, alerts,<br/>decisions, audit log")]
        panel["Review panel (optional)<br/>up to 3 reviewers + writer"]
        ui["SOC console, local panel,<br/>command line"]
        notif["Notifications"]
    end

    llm["Model provider<br/>Ollama or a hosted API"]
    chan["Teams, Slack, webhook"]
    person(["A person decides"])
    waf["WAF"]

    siem --> watcher
    wafapi --> watcher
    file --> watcher
    watcher --> engine
    engine -- "alert, rule, brief from the figures" --> store
    store -- "summary: figures and labels" --> panel
    panel <--> llm
    panel -- "votes and checked brief" --> store
    store --> ui
    store --> notif
    notif --> chan
    ui --> person
    chan --> person
    soar["SOAR, n8n, scripts"]
    chan -- "signed webhook" --> soar
    soar -- "HTTP API with a token:<br/>read, annotate, decide" --> ui
    person -- "copies the rule by hand (any WAF)" --> waf
    person -- "approves, and OAW creates it (Cloudflare only, if enabled)" --> waf
```

1. **Sources** (`src/oaw/sources/`, `src/oaw/clients/cloudflare.py`). Each service reads one window of traffic at a time, complete or not at all. OAW only reads from them.
2. **Watcher** (`src/oaw/watcher.py`, and `oaw run --loop` in local mode). Goes over the services, up to `workers` at once, and asks the cycle in `src/oaw/service.py` to process each pending window.
3. **Engine** (`src/oaw/engine.py`). Compares the window with the history, raises the alert, builds the candidate rules and replays them. No model is involved: [how it decides](how-it-works.md).
4. **Store** (`src/oaw/store.py`). One SQLite file with the aggregated traffic, the alerts, the decisions and the audit log. The alert is stored, and visible, before any model is asked.
5. **Review panel** (`src/oaw/review.py`, `src/oaw/llm.py`, `src/oaw/grounding.py`). Optional. Up to three reviewers read a summary of figures and labels and vote; a writer turns it into the brief; every figure in the answer is checked against the summary. The panel can hold a rule back, never approve one: [models.md](models.md).
6. **SOC console, local panel and notifications** (`src/oaw/server.py`, `src/oaw/api.py`, `src/oaw/panel.py`, `src/oaw/notifications.py`). The alert, its evidence, the rule compiled for the WAF of the service (`src/oaw/waf/`) and where to deploy it reach a person.
7. **Integrations.** A `webhook` channel posts each alert as signed JSON under a [versioned contract](webhook.md). A tool that wants to read more or to decide calls the same HTTP API the console uses, with an [API token](api.md) that acts as its owner and never administers (`src/oaw/api.py`, `src/oaw/auth.py`). Examples for Cortex XSOAR and n8n are in [`examples/integrations/`](../examples/integrations/).
8. **WAF.** A person applies the rule by hand. Only for Cloudflare, and only if it is enabled in three places, OAW creates the rule itself after the approval and withdraws it when it expires (`src/oaw/appliers.py`).

## The SOC server as deployed

```mermaid
flowchart LR
    analyst(["Analysts' browsers"])
    proxy["Reverse proxy with TLS<br/>(Caddy, nginx)"]
    subgraph host["One machine or container"]
        server["oaw server<br/>threads: web, watcher, notifications"]
        db[("SQLite database<br/>+ -wal, -shm")]
        secrets["secrets.env (mode 600)"]
        conf["soc.toml, ca/"]
    end
    out["Outgoing, HTTPS:<br/>SIEMs and WAF APIs,<br/>model provider,<br/>Teams, Slack, webhooks,<br/>audit log forwarding"]

    analyst -- HTTPS --> proxy
    tools(["Your tools, with an API token"]) -- HTTPS --> proxy
    proxy -- "HTTP, Host kept,<br/>X-Forwarded-For" --> server
    server --- db
    server --- secrets
    server --- conf
    server --> out
```

- The server listens in clear text and refuses to start outside `127.0.0.1` without `--behind-proxy` or a certificate.
- Everything that has to be backed up is the database, `secrets.env`, the configuration and `ca/`: [operations guide](soc.md#parts-and-files).
- What goes out through each arrow, and how to turn it off, is in [What leaves your network](data-leaving-the-network.md). Audit forwarding over syslog is the one outgoing path without TLS.
- One process and SQLite on local disk: no high availability, and how many services one server can take has not been measured.

## Where to change things

| To add | Look at |
| --- | --- |
| A WAF | [adding-a-waf.md](adding-a-waf.md) |
| A log source | `src/oaw/sources/`: a class with `read(since, until)` that yields the complete window or raises `SourceError` |
| A model provider | `PROVIDERS` in `src/oaw/llm.py` |
| A notification channel | `Remote` in `src/oaw/notifications.py`. A change to the webhook body has to keep [the contract](webhook.md) |
| A route that tokens can call | The route table of `src/oaw/api.py`, then `python tools/api_reference.py` to rewrite [api.md](api.md) |
| A language of the pages | `src/oaw/locales/` |
