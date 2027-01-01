# Roadmap

No dates: this is a side project with one maintainer. The order is what counts. Open an issue before starting something large.

How releases work: a patch release carries documentation and fixes and never changes the database schema. A minor release has one theme and at most one schema migration, with a note in [docs/upgrading.md](docs/upgrading.md).

## 0.10: integrations (this release)

The question an MSSP asks first is how alerts reach its own tools.

- **Webhook contract.** The body of a `webhook` channel is versioned (`schema: 1`, with an `event` field) and documented in [docs/webhook.md](docs/webhook.md), with a JSON Schema and signature examples that the tests run.
- **Examples** in [`examples/integrations/`](examples/integrations/): Cortex XSOAR, n8n and a signature checker. The n8n one has been tried once, without sending to Slack or email; the XSOAR one has not been tried against the product.
- **API tokens** (`Authorization: Bearer oaw_...`) with two scopes, `read` and `decide`, and an [API reference](docs/api.md) whose route list is generated from the code.
- **Optional TOTP second factor** for the SOC console, with recovery codes.
- The database goes to schema 11.

## 0.11: identity, and the rest of the integrations

What was planned for 0.10 and not built, together with single sign-on. Detail in [docs/plans/0.10-integrations-identity.md](docs/plans/0.10-integrations-identity.md).

Already built, not released yet: **lifecycle events** (alert approved and closed, rule applied and withdrawn, late review) with each channel choosing what it receives, an **authentication header** and a **delivery identifier** for webhook channels, and **email notifications** with templates, copies, several per client and a mail server in Compose ([docs/notifications.md](docs/notifications.md)). They take the database to schema 12.

- **OpenID Connect** sign-in with Microsoft Entra ID and Google.
- **An OpenAPI document and the `/api/v1` prefix**, as the supported surface of the API.
- **A different role per client** for the same user.
- **Second factor:** a QR code in the enrolment page, and the secret encrypted at rest.
- **An administration page for tokens** in the console. Today an administrator lists and revokes them through the API and the command line.
- LDAP only if users ask for it: it would add the first optional third-party dependency.

Open questions for 0.11: whether a `decide` token should be able to approve a rule or only to annotate and close, and whether a routine password change should keep revoking the tokens of that user.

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
