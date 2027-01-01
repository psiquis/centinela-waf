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
    "volume_title": ("Unusual volume ({id})", "Volumen inusual ({id})"),
    "actor": ("Known actor present: {note} ({n} requests).", "Actor conocido presente: {note} ({n} peticiones)."),
    "mitigated": (
        "The WAF had already stopped {n} requests, which were not counted.",
        "El WAF ya había parado {n} peticiones, que no se han contado.",
    ),
    "panel_line": ("Review panel: {what}.", "Panel de revisión: {what}."),
    "panel_against": (
        "The panel advises against the rule: {why}. Creating it takes two people.",
        "El panel desaconseja la regla: {why}. Para crearla hacen falta dos personas.",
    ),
    "proposed": ("Proposed rule: {rule}.", "Regla propuesta: {rule}."),
    "rule_set": (
        "It is one of {n} rules for the same attack: none is enough alone, together they cover {pct}.",
        "Es una de {n} reglas para el mismo ataque: ninguna basta sola, juntas cubren el {pct}.",
    ),
    # the command line is in English in both languages, and both commands need who decides and why
    "decide_cli": (
        'To decide: oaw approve {id} --person NAME --reason "WHY", or oaw legitimate {id} with the same options',
    )
    * 2,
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
    # what happens to an alert after it was told: only for the channels that ask for these events
    "link_seen": ("See it in the console: {url}", "Véala en la consola: {url}"),
    "title_alert_reviewed": ("Review panel finished", "El panel de revisión ha terminado"),
    "title_alert_approved": ("Rule approved", "Regla aprobada"),
    "title_alert_closed": ("Alert closed", "Alerta cerrada"),
    "title_rule_applied": ("Rule in the WAF", "Regla en el WAF"),
    "title_rule_withdrawn": ("Rule removed from the WAF", "Regla retirada del WAF"),
    "approved_until": ("Approved: {rule}. In force until {until}.", "Aprobada: {rule}. En vigor hasta {until}."),
    "closed_legitimate": ("Closed as legitimate traffic.", "Cerrada como tráfico legítimo."),
    "closed_known_actor": (
        "Closed as legitimate traffic of a known actor.",
        "Cerrada como tráfico legítimo de un actor conocido.",
    ),
    "closed_handled_elsewhere": ("Closed as handled outside OAW.", "Cerrada como tratada fuera de OAW."),
    "closed_rejected": ("Closed: the rule was rejected.", "Cerrada: la regla se ha rechazado."),
    "rule_applied_oaw": ("OAW created {rule} in the WAF.", "OAW ha creado {rule} en el WAF."),
    "rule_applied_person": (
        "A person marked {rule} as added to the WAF by hand.",
        "Una persona ha marcado {rule} como puesta a mano en el WAF.",
    ),
    "rule_withdrawn_oaw": ("OAW removed {rule} from the WAF.", "OAW ha retirado {rule} del WAF."),
    "rule_withdrawn_person": (
        "A person marked {rule} as removed from the WAF.",
        "Una persona ha marcado {rule} como retirada del WAF.",
    ),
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
