"""The texts people read, in English and Spanish.

``locales/en.json`` and ``es.json`` are the only catalog: both pages receive it whole (see ``pages``) and the
notifications take from it, under ``server.<code>``, the translation of what the server sends with a code. There is
one catalog and not one per page because every key they share says the same. A text that only one page uses has its
own group (``board.``, ``wizard.``…). Keys are in alphabetical order; a value is a text or, for plurals, a table with
"one" and "other". The sentences only notifications have are here, in ``_TEXTS``.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from functools import cache
from importlib import resources
from typing import Any

from oaw.messages import join_sentences

LANGUAGES = ("en", "es")


@cache
def catalog(language: str) -> dict[str, Any]:
    """Every text of a language, as in its file."""
    file_path = resources.files("oaw").joinpath("locales", f"{language}.json")
    return dict(json.loads(file_path.read_text(encoding="utf-8")))


def server_text(language: str, code: str, params: Mapping[str, Any] | None, message: str) -> str:
    """A server message in ``language``; the English one if there is no translation."""
    if code == "joined" and params:
        return join_sentences([server_text(language, x["code"], x["params"], x["message"]) for x in params["parts"]])
    template = catalog(language).get(f"server.{code}") if language != "en" else None
    if template is None:
        return message
    given = {
        k: server_text(language, v["code"], v["params"], v["message"]) if isinstance(v, dict) else str(v)
        for k, v in (params or {}).items()
    }
    return re.sub(r"\{(\w+)\}", lambda m: given.get(m[1], m[0]), template)


_TEXTS: dict[str, tuple[str, str]] = {
    "expired_title": ("Rule {id} expired", "La regla {id} ha caducado"),
    "expired_over": ("The term of {rule} is over.", "Ha terminado el plazo de {rule}."),
    "expired_remove": (
        "Remove it from the WAF if it is not removed automatically.",
        "Retírela del WAF si no se retira sola.",
    ),
    "volume_cause": ("possible volumetric attack", "posible ataque volumétrico"),
    "unreadable_cause": ("the records could not be read", "no se han podido leer los registros"),
    "not_analyzed": ("Window not analyzed: {what} ({id})", "Ventana sin analizar: {what} ({id})"),
    "ignored": (
        "{field} was not used to decide: history was grouped with a different configuration. Reload it.",
        "{field} no se ha usado para decidir: el histórico se agrupó con otra configuración. Recárguelo.",
    ),
    "shift": (
        "{field} {value}: from {before} to {now} of traffic",
        "{field} {value}: de {before} a {now} del tráfico",
    ),
    "behaviour": ("Behavior: {what}.", "Comportamiento: {what}."),
    "errors": ("many 4xx errors", "muchos errores 4xx"),
    "many_paths": ("nearly every request hits a different path", "casi cada petición va a una ruta distinta"),
    "probing": ("probing for paths that do not exist", "sondeo de rutas que no existen"),
    "sensitive_path": ("hammering a sensitive path", "insistencia en una ruta sensible"),
    "no_static_assets": ("visitors that do not load static assets", "visitantes que no cargan recursos estáticos"),
    "volume_title": ("Unusual volume ({id})", "Volumen inusual ({id})"),
    "volume_no_rule": ("Open Autonomous WAF does not propose a rule for volume.", "Open Autonomous WAF no propone reglas por volumen."),
    "failures": ("failures", "errores"),
    "requests_word": ("requests", "peticiones"),
    "volume_line": (
        "Volume{where}: {now} {what} against the usual {median} at this hour.",
        "Volumen{where}: {now} {what} frente a las {median} habituales a esta hora.",
    ),
    "on_path": (" on {path}", " en {path}"),
    "actor": ("Known actor present: {note} ({n} requests).", "Actor conocido presente: {note} ({n} peticiones)."),
    "mitigated": (
        "The WAF had already stopped {n} requests, which were not counted.",
        "El WAF ya había parado {n} peticiones, que no se han contado.",
    ),
    "from_clients": (" from {n} IPs", " desde {n} IP"),
    "requests_no_status": ("{n} requests{who}.", "{n} peticiones{who}."),
    "requests": ("{n} requests{who}, {pct} with a 4xx error.", "{n} peticiones{who}, {pct} con error 4xx."),
    "model_says": ("According to the model ({verdict}): {text}", "Según el modelo ({verdict}): {text}"),
    "proposed": (
        "Proposed rule: {rule}. It covers {coverage} of the excess and would have affected at most {collateral} of historical traffic.",
        "Regla propuesta: {rule}. Cubre el {coverage} del exceso y habría afectado, como mucho, al {collateral} del tráfico histórico.",
    ),
    "rule_set": (
        "It is one of {n} rules for the same attack: none is enough alone, together they cover {pct}.",
        "Es una de {n} reglas para el mismo ataque: ninguna basta sola, juntas cubren el {pct}.",
    ),
    "decide_cli": ("To decide: oaw approve {id} or oaw reject {id}",) * 2,
    "decide_console": ("Decide it in the console", "Decida en la consola"),
    "link": ("Decide in the console: {url}", "Decida en la consola: {url}"),
    "title_reminder": ("Reminder, still pending", "Recordatorio, sigue pendiente"),
    "title_rule": ("Possible attack, rule proposed", "Posible ataque, regla propuesta"),
    "title_no_rule": ("Possible attack, no safe rule", "Posible ataque, sin regla segura"),
    "title_withdraw": ("Rule to remove by hand", "Regla que hay que retirar a mano"),
    "withdraw": (
        "The term of {rule} is over and it is still marked as in place. Remove it and mark it as removed.",
        "Ha terminado el plazo de {rule} y sigue marcada como puesta. Retírela y márquela como retirada.",
    ),
    "no_rule": ("No rule: {why}.", "Sin regla: {why}."),
    # the "Deploy to" block
    "deploy_to": ("Deploy to:", "Dónde aplicarla:"),
    "Client": ("Client", "Cliente"),
    "Domain": ("Domain", "Dominio"),
    "WAF": ("WAF", "WAF"),
    "not_filled": ("Not filled in for this service: {fields}", "Faltan datos de este servicio: {fields}"),
    "path": ("Console path (guidance): {text}", "Ruta en la consola (orientativa): {text}"),
    "who": ("Who deploys it: {text}", "Quién la crea: {text}"),
    "rule_name": ("Rule name: {name}. {order}", "Nombre de la regla: {name}. {order}"),
    "action": ("Initial action: {action}. {effect}", "Acción inicial: {action}. {effect}"),
    "removal": ("Removal: {text}", "Retirada: {text}"),
}  # fmt: skip


def text(language: str, key: str, **params: Any) -> str:
    return _TEXTS[key][1 if language == "es" else 0].format(**params)
