# Roadmap

No dates: this is a side project with one maintainer. The order is what counts. Open an issue before starting something large.

How releases work: a patch release (0.9.x) carries documentation and fixes and never changes the database schema. A minor release has one theme and at most one schema migration, with a note in [docs/upgrading.md](docs/upgrading.md).

## 0.9.1: documentation and fixes (this release)

- The README is a landing page; the reference material moved to [`docs/`](docs/README.md).
- New pages: architecture, what leaves your network, FAQ, a real detection, upgrading.
- Command line: every option has help, and the hint after a proposal is a command that works.
- Console: the reasons of a reviewer no longer wrap in a narrow column.
- No schema change and no new feature.

## 0.10: integrations

The question an MSSP asks first is how alerts reach its own tools.

- **Webhook contract.** A documented, versioned body for the signed webhook, with a verification example, so that a SOAR or a workflow tool (n8n, Cortex XSOAR, Tines) can rely on it. `docs/webhook.md`.
- **API tokens and API reference.** Tokens for integrations, separate from the sessions of people, and `docs/api.md`. Whether a token may approve a rule is an open question; the starting position is no: a token reads, annotates and closes, and approving stays with a logged-in person.
- **Optional TOTP second factor** for the SOC console. Already written on a branch; it waits for 0.10 because it migrates the schema.
- Examples of workflows as files in `examples/`, once the contract is frozen.

## 0.11: identity

- **OpenID Connect** sign-in with Microsoft Entra ID and Google.
- **Email notifications.**
- LDAP only if users ask for it: it would add the first optional third-party dependency.

## Later: trust

What would make the unverified parts trusted. Help is most welcome here, because it needs products the maintainer does not have.

- Validate generated rules in the console of each WAF ([how](docs/good-first-issues.md)). Nine of ten are unverified.
- Test the SIEM connectors against real Splunk and XSIAM, and the AWS, Azure and F5 log APIs against the real services.
- Start the Compose deployment end to end and add it to CI.
- Measure the review panel with hosted and local models on the evaluation scenarios, and publish the results.
- Sizing: how many services and how much traffic one server takes.
- Better separation inside shared networks (JA4 where available, more signals).
- Read what the WAF already blocked from Cloudflare.

## Further out

- A role per client, for analysts who work for several.
- A database other than SQLite for large MSSPs.
- More console languages.

## Known gaps from the last review round

The tests marked `xfail` in `tests/` describe hardening that is not finished yet: model connections and a few error paths of the console and the command line. Help is welcome.
