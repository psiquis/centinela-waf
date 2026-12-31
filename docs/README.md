# Documentation

The landing page is the [README](../README.md) ([en español](README.es.md)).

## Evaluate

- [A real detection](real-detection.md): one case on our own site, with what worked and what did not.
- [What is tested, what is not, and known limits](testing-and-limits.md)
- [FAQ](faq.md)
- [What leaves your network](data-leaving-the-network.md)

## Install and operate

- [Local mode](local-mode.md): one machine, the local panel or a configuration file.
- [SOC server: operations guide](soc.md): users, TLS, backups, retention, audit log, monitoring, troubleshooting.
- [Configuration reference](configuration.md): WAFs, rule creation, deployment targets, log sources.
- [Log sources](log-sources.md): what each vendor API gives, needs and costs.
- [Models and the review panel](models.md)
- [Upgrading](upgrading.md)
- One page per WAF: [Cloudflare](waf/cloudflare.md), [AWS WAF](waf/aws.md), [Azure Front Door](waf/azure_fd.md), [Azure Application Gateway](waf/azure_appgw.md), [Akamai](waf/akamai.md), [F5 Distributed Cloud](waf/f5_xc.md), [F5 BIG-IP](waf/f5_bigip.md), [Imperva](waf/imperva.md), [Fastly](waf/fastly.md), [Google Cloud Armor](waf/gcp_armor.md).

## Understand

- [How it decides](how-it-works.md)
- [Architecture](architecture.md)
- [Glossary](GLOSSARY.md)
- [Security design and threat model](../SECURITY.md)

## Integrate

- Notifications to Teams, Slack and a signed webhook: [operations guide](soc.md#notifications) and [what each one carries](data-leaving-the-network.md#notification-channels).
- Webhook contract and API reference: coming in 0.10 ([roadmap](../ROADMAP.md)).

## Contribute

- [CONTRIBUTING](../CONTRIBUTING.md), [good first issues](good-first-issues.md), [adding a WAF](adding-a-waf.md), [roadmap](../ROADMAP.md).
