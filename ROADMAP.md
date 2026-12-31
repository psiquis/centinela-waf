# Roadmap

No dates: this is a side project. Open an issue before starting something large.

## 0.9.x (now)
- Validate generated rules in the console of each WAF (help wanted)
- Fix findings of the latest review of the console and the model connections
- Measure API models on the evaluation scenarios

## 0.10
- Integrations and identity: email and SOAR notifications, API tokens and reference, TOTP, OpenID Connect (Microsoft, Google) and LDAP. Detailed plan: [docs/plans/0.10-integrations-identity.md](docs/plans/0.10-integrations-identity.md)
- Better separation inside shared networks (JA4 where available, more signals)
- Read what the WAF already blocked from Cloudflare
- Test the SIEM connectors against real Splunk and XSIAM

## Later
- A database other than SQLite for large MSSPs
- More console languages

## Known gaps from the last review round
The tests marked `xfail` in `tests/` describe hardening that is not finished yet: model connections and a few error paths of the console and the command line. Help is welcome.
