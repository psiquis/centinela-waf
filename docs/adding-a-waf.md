# Adding a WAF

A WAF is one module in [`src/oaw/waf/`](../src/oaw/waf) that turns the neutral rule into the text a person pastes into that product. Nothing here talks to the WAF.

Four things to write:

1. `src/oaw/waf/<id>.py`, with a `SPEC`.
2. One line in `_MODULES` of `src/oaw/waf/__init__.py`. The order is the one shown to the user.
3. The texts, in English and Spanish.
4. `tests/waf/test_<id>.py`.

`deploy.py`, `config.py`, `service.py`, the API and the pages read the registry and need no change.

## The module

```python
"""Example WAF: a custom rule of a policy. Schema: https://docs.example.com/custom-rules"""

def _compile(r, name, op, end) -> CompiledRule:
    ...

SPEC = WAF(id="example", name="Example WAF", compile_rule=_compile, ...)
```

Start from the closest existing one: `aws.py` (JSON, one action), `cloudflare.py` (an expression, several actions) or `akamai.py` (end date inside the rule).

### Fields of `SPEC` (class `WAF` in `base.py`)

| Field | What it is |
| --- | --- |
| `id` | Lowercase letters, digits and `_`. It is what goes in `waf = "…"` and in the message codes, so it does not change later |
| `name` | Name of the product, as the vendor writes it |
| `compile_rule` | See below |
| `conditions` | Those of `ja4`, `asn`, `ua`, `method`, `path` that the product expresses **with the same meaning** with which they are replayed. If in doubt, leave it out: the engine then does not propose it. Say why in a comment |
| `actions` | `Action(name, effect, visible, blocks)`, with the name the product uses. The first is the default and has to be the one with the lowest impact. `visible`: whoever visits the website notices it. `blocks`: it cuts requests off |
| `target` | `TargetField(key, label, pattern or choices, optional)`: the names an analyst needs to find where the rule goes |
| `options` | Keys accepted in `waf_options`: `action` (only if there are several actions), `priority`, `ip_source`, `asn_lists` (no longer used) |
| `template` | Log format offered by default, one of `FIELD_TEMPLATES` in `sources`. `normalized` if there is none for this product |
| `priority` | Range of the `priority` option |
| `end_in_rule` | The compiled rule carries its end date |
| `value_filter` | `(condition, value) -> bool`: `False` for a value the product does not express, although it expresses the field. See below |
| `by_hand` | Message code that says who creates the rule. `deploy_how_manual` unless there is an applier |
| `one_of` | `{"need": ("field_a", "field_b")}`: optional fields of which one is required |
| `labels` | English names of the `one_of` needs, and of anything shown that is not a field |
| `check_target` | Function that checks fields against each other. Raise `bad_target(msg("code"))` |
| `complete_target` | Last word on the fields shown and missing. Only Cloudflare uses it, for its zone |

### A value the product does not express

`conditions` works per field. When a product takes a field but not every value of it (some HTTP methods, say), pass `value_filter`. It is consulted through `WAF.accepts(condition, value)`: the engine proposes no rule with a refused value for that WAF, and `compile_rule` of `oaw.waf` (hence `oaw show --waf <id>`) answers that the WAF cannot express the condition. The module's own compiler never sees it, so it still never drops or rejects anything.

### What `compile_rule` receives and returns

`compile_rule(r, name, op, end)`:

- `r`: the conditions, already validated: `ja4`, `ua`, `method`, `path` are text and `asn` an integer. Only keys listed in `conditions` arrive, one to all of them. All must match.
- `name`: `oaw-<identifier of the alert>`. Adapt it if the product does not allow hyphens.
- `op`: the options of the service, already validated, plus `start` (a `datetime` in UTC). A missing key means the default.
- `end`: when the rule has to stop working. Write it with `iso(end)` if the product supports expiry, and set `end_in_rule`.

It returns `CompiledRule(id, body, action, warnings)`. `body` is what is pasted, complete, with no placeholders other than those a warning explains; `json_body()` writes JSON. `action` is the name of the action it goes out with.

It never drops a condition: a rule that is wider than the one replayed has not been tested by anybody. It does not raise either; what cannot be expressed is left out of `conditions`.

### Warnings

What a person has to know before pasting the rule: a plan it needs, a slot to choose, an object to create first. Each one is a message, `msg("warn_<id>_<what>", asn=v)`, never a loose string: that is how it gets translated.

## The texts

Add to `CATALOG` in `src/oaw/messages.py`:

- `waf_where_<id>`: one sentence, where the rule goes.
- `deploy_path_<id>`: the way there in the console of the product.
- `warn_<id>_…`, and any new effect of an action (`deploy_effect_…` already covers logging, a challenge and blocking).

Then, in `src/oaw/locales/en.json` and `es.json`, in alphabetical order (a test checks the order and that both have the same keys and the same `{holes}`):

- `server.<code>` for each of those codes. The English text is the same as in `CATALOG`.
- `target.<key>` for each target field, each `one_of` need and each entry of `labels` that does not exist yet.
- `waf_action.<name>` for each new action name.

Rebuild the static demo afterwards: `python tools/build_static_demo.py`.

## The tests

`tests/waf/test_<id>.py` needs a `TARGET`, a complete and valid deployment target. With it, `tests/waf/test_contract.py` checks what every WAF has to fulfil: texts in both languages, every action compiles, a default that no visitor notices, the end date, the target.

Add the tests of the product: the exact output for a rule with every condition (`rule("<id>")` builds it), compared with the schema the vendor publishes or, if there is a library with it, validated by that library. Put the address of the documentation next to it.

Passing them does not mean the product accepts the rule. Until somebody has tried it there, the README says that it has not been tested against the product.
