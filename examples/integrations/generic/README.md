# Checking the signature of a webhook

[`verify_signature.py`](verify_signature.py) checks `X-OAW-Signature` over a body, with the Python standard library and nothing else. Use it as it is behind a receiver of your own, or copy its `verify` function: it is the same one as in [the contract](../../../docs/webhook.md#signature), and the tests of the project run both against requests the server really sent.

```bash
export OAW_WEBHOOK_KEY='the signing key of the channel'
python verify_signature.py --date "$X_OAW_DATE" --signature "$X_OAW_SIGNATURE" body.json
```

The body can also come on standard input. Exit status: `0` authentic and recent, `1` not, `2` it could not be checked (no key, bad arguments).

- The body has to be the bytes received, untouched. Save them before any JSON parser sees them: `curl`, a proxy or a framework that parses and writes the JSON again changes the bytes, and the signature no longer matches.
- A signature older than `--max-age` seconds (300 by default) is refused, to stop replays. Keep the clock synchronised.
- The key is read from an environment variable (`--key-env` names another) and never from the command line, where other users of the machine could read it.
