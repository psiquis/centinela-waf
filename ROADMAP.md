# Roadmap

No dates: this is a side project with one maintainer. The order is what counts. Open an issue before starting something large.

How releases work: a patch release carries documentation and fixes and never changes the database schema. A minor release has one theme and at most one schema migration, with a note in [docs/upgrading.md](docs/upgrading.md).

## Where it stands

The latest release is **0.13.0**. What each version brought is in the [changelog](CHANGELOG.md):

- **0.10** integrations: the webhook contract, API tokens and an optional second factor.
- **0.11** lifecycle events, email and authenticated webhooks, and what "healthy" means on a server.
- **0.12** stronger rules on distributed attacks, and a clearer way to decide on an alert.
- **0.13** one mail server for the installation, email templates and several notifications per client.

## 0.14: access (built, not released yet)

**Access profiles**: a set of clients with a role, given to as many people as needed. A person can have several, so they can be analyst of some clients and read-only on others ([guide](docs/soc.md#access-profiles)). Database schema 15.

**Threat intelligence per client** with the client's own key, starting with AbuseIPDB ([guide](docs/soc.md#threat-intelligence)). Address lists downloaded daily classify each alert. VirusTotal and GreyNoise come next ([#69](https://github.com/psiquis/open-autonomous-waf/issues/69)). Not tried with a real key yet.

## Next: identity and API

Planned and not built. Detail in [docs/plans/0.10-integrations-identity.md](docs/plans/0.10-integrations-identity.md).

- **OpenID Connect** sign-in with Microsoft Entra ID and Google, and how its groups map to access profiles.
- **An OpenAPI document and the `/api/v1` prefix**, as the supported surface of the API.
- **Second factor:** a QR code in the enrolment page, and the secret encrypted at rest.
- **An administration page for tokens** in the console. Today an administrator lists and revokes them through the API and the command line.
- LDAP only if users ask for it: it would add the first optional third-party dependency.

Open questions: whether a `decide` token should be able to approve a rule or only to annotate and close, and whether a routine password change should keep revoking the tokens of that user.

## Later: trust

What would make the unverified parts trusted. Help is most welcome here, because it needs products the maintainer does not have.

- Validate generated rules in the console of each WAF ([how](docs/good-first-issues.md)). Nine of ten are unverified.
- Try the XSOAR example against the real product, and the n8n one with its Slack and email nodes.
- Test the SIEM connectors against real Splunk and XSIAM, and the AWS, Azure and F5 log APIs against the real services.
- Send the email notifications through real mail providers and see them in real mail clients.
- Measure the review panel with hosted and local models on the evaluation scenarios, and publish the results.
- Sizing: how many services and how much traffic one server takes.
- Better separation inside shared networks (JA4 where available, more signals).
- Read what the WAF already blocked from Cloudflare.

## Further out

- A database other than SQLite for large MSSPs.
- More console languages.
- SAML, SCIM provisioning, WebAuthn.

## Known gaps from the last review round

The tests marked `xfail` in `tests/` describe hardening that is not finished yet: three texts the cleaning of what a model writes gets wrong, one sentence missing in the documentation and one error path of the command line. The list is in [docs/testing-and-limits.md](docs/testing-and-limits.md#what-continuous-integration-runs). Help is welcome.
