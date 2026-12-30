"""Names used by Centinela 0.4.0, which was written in Spanish, and their English equivalents.

This is the only module that keeps the old words: the database migration (see ``migrations``) and
``centinela migrate-config`` need them.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any


def _pairs(text: str) -> dict[str, str]:
    return dict(pair.split("=", 1) for pair in text.split())


EVENT_FIELDS = _pairs("metodo=method ruta=path estado=status accion_waf=waf_action")
SPANISH_FIELDS = {new: name for name, new in EVENT_FIELDS.items()}  # the names 0.4.0 read by default
RULE_FIELDS = _pairs("metodo=method ruta=path")

# keys of the TOML file that keep their name (url, ca, waf, asn, ua, debate, syslog...) are not listed
CONFIG = _pairs(
    "modo=mode base_datos=database caducidad_horas=expiry_hours silencio_horas=silence_hours servicios=services "
    "avisos=notifications retencion_dias=retention_days red=network inactividad_minutos=idle_minutes "
    "recordatorio_horas=reminder_hours plazo_servicio_segundos=service_timeout_seconds trabajadores=workers "
    "auditoria=audit"
)
NETWORK = _pairs("permitidos=allowed usar_proxy=use_proxy")
CLOUDFLARE = _pairs("secreto_env=secret_env permitir_aplicar=allow_apply")
NOTIFICATION = _pairs("tipo=type firma_env=signature_env permitir_http=allow_http")
AUDIT = _pairs("firma_env=signature_env permitir_http=allow_http")
MODEL = _pairs("tipo=type modelo=model secreto_env=secret_env permitir_http=allow_http espera=wait esfuerzo=effort "
               "juez=judge")  # fmt: skip
SERVICE = _pairs(
    "fuente=source rutas=paths rutas_sensibles=sensitive_paths tokens_ua=ua_tokens condiciones=conditions "
    "excepciones=exceptions ajustes=thresholds opciones_waf=waf_options ventana_minutos=window_minutes "
    "retraso_minutos=delay_minutes dias_base=baseline_days zona=zone dominio=domain "
    "min_dias_base=min_baseline_days max_eventos=max_events permite_aplicar=allow_apply "
    "doble_aprobacion=dual_approval permite_afectar_visitantes=allow_visitor_impact permite_bloqueo=allow_block "
    "actores_conocidos=known_actors conexion=connection conexion_waf=waf_connection"
)
SOURCE = _pairs(
    "tipo=type consulta=query secreto_env=secret_env indice=index campo_tiempo=time_field filtro=filter "
    "plantilla=template campos=fields zona=zone con_ja4=with_ja4 permitir_http=allow_http espera=wait "
    "espera_maxima=max_wait pausa=pause pagina=page usuario=user clave_id=key_id tipo_clave=key_type ruta=path"
)
THRESHOLDS = _pairs(
    "max_colateral=max_collateral min_cobertura=min_coverage min_efecto=min_effect min_cuota=min_share "
    "min_peticiones=min_requests min_senales=min_signals min_base=min_baseline "
    "min_dias_semana=min_weekday_days max_reglas=max_rules factor_volumen=volume_factor "
    "min_exceso_volumen=min_volume_excess"
)
WAF_OPTIONS = _pairs("accion=action prioridad=priority listas_asn=asn_lists")
ACTOR = _pairs("nota=note caduca=expires")

SOURCE_TYPES = {"fichero": "file"}
FIELD_TEMPLATES = {"normalizado": "normalized"}
KEY_TYPES = {"estandar": "standard", "avanzada": "advanced"}
NOTIFICATION_TYPES = {"consola": "console"}
MODES: dict[str, str] = {}
ROLES = {"analista": "analyst", "lectura": "read-only"}

# a key that only exists in the old format, anywhere in the file, means the file has not been converted
_OLD_ONLY = frozenset().union(
    CONFIG, NETWORK, CLOUDFLARE, NOTIFICATION, MODEL, SERVICE, SOURCE, THRESHOLDS, WAF_OPTIONS, ACTOR
)


def has_old_keys(data: Any) -> bool:
    if isinstance(data, Mapping):
        for key, value in data.items():
            if key in _OLD_ONLY:
                return True
            # the names of the services and the query of the SIEM belong to the tenant, not to us
            if key == "services" and isinstance(value, Mapping):
                value = list(value.values())
            if key != "filter" and has_old_keys(value):
                return True
    return isinstance(data, list) and any(map(has_old_keys, data))


def _rename(data: Any, names: Mapping[str, str]) -> Any:
    if not isinstance(data, Mapping):
        return data
    return {names.get(k, k): v for k, v in data.items()}


def rule(data: Any) -> Any:
    """A rule or an exception: ``{field: value}``."""
    return _rename(data, RULE_FIELDS)


def notification(data: Any) -> Any:
    out = _rename(data, NOTIFICATION)
    if isinstance(out, dict) and "type" in out:
        out["type"] = NOTIFICATION_TYPES.get(out["type"], out["type"])
    return out


def actor(data: Any) -> Any:
    return _rename(data, ACTOR)


def connection(data: Any) -> Any:
    """The data of a connection stored by the SOC mode. Its type is a column and field names are never here."""
    return _convert_source(data)


def source(data: Any, kind: str | None = None) -> Any:
    """``kind`` is the type of source when it is not written in ``data``, as in the SOC database."""
    out = _convert_source(data)
    if not isinstance(out, dict):
        return out
    if "query" in out:
        out["query"] = str(out["query"]).replace("{paso}", "{step}")
    old = data.get("plantilla", data.get("template"))
    # «normalizado» was the default template (except for Cloudflare analytics) and its field names were Spanish:
    # the logs and the stored queries still use them
    kind = SOURCE_TYPES.get(kind or "", kind) or data.get("tipo", "cloudflare" if "zona" in data else None)
    if kind != "cloudflare" and old in (None, "normalizado"):
        out["fields"] = {**SPANISH_FIELDS, **out.get("fields", {})}
    return out


def _convert_source(data: Any) -> Any:
    out = _rename(data, SOURCE)
    if not isinstance(out, dict):
        return out
    if "type" in out:
        out["type"] = SOURCE_TYPES.get(out["type"], out["type"])
    if "key_type" in out:
        out["key_type"] = KEY_TYPES.get(out["key_type"], out["key_type"])
    if "template" in out:
        out["template"] = FIELD_TEMPLATES.get(out["template"], out["template"])
    if "fields" in out:  # the keys are ours; the values are the names the tenant's logs use
        out["fields"] = _rename(out["fields"], EVENT_FIELDS)
    return out


def service(data: Any, kind: str | None = None) -> Any:
    """A ``[servicios.x]`` table, or the service configuration stored by the SOC mode, whose source type is
    that of its connection: ``kind``."""
    out = _rename(data, SERVICE)
    if not isinstance(out, dict):
        return out
    if "source" in out or kind not in (None, "cloudflare"):
        out["source"] = source(out.get("source", {}), kind)
    if "conditions" in out:
        out["conditions"] = [RULE_FIELDS.get(c, c) for c in out["conditions"]]
    if "exceptions" in out:
        out["exceptions"] = [rule(e) for e in out["exceptions"]]
    if "thresholds" in out:
        out["thresholds"] = _rename(out["thresholds"], THRESHOLDS)
    if "waf_options" in out:
        out["waf_options"] = _rename(out["waf_options"], WAF_OPTIONS)
    if "known_actors" in out:
        out["known_actors"] = [actor(a) for a in out["known_actors"]]
    return out


def config(data: Mapping[str, Any]) -> dict[str, Any]:
    """A whole 0.4.0 TOML file, already parsed."""
    out: dict[str, Any] = _rename(data, CONFIG)
    if "network" in out:
        out["network"] = _rename(out["network"], NETWORK)
    if "cloudflare" in out:
        out["cloudflare"] = _rename(out["cloudflare"], CLOUDFLARE)
    if "audit" in out:
        out["audit"] = _rename(out["audit"], AUDIT)
    if "notifications" in out:
        out["notifications"] = [notification(n) for n in out["notifications"]]
    if "llm" in out:
        out["llm"] = _rename(out["llm"], MODEL)
        if "judge" in out["llm"]:
            out["llm"]["judge"] = _rename(out["llm"]["judge"], MODEL)
    if "services" in out:
        out["services"] = {name: service(s) for name, s in out["services"].items()}
    return out


# --- stored data -------------------------------------------------------------------

DECISIONS = _pairs(
    "sin_alerta=no_alert cambio_sin_hostilidad=change_not_hostile alerta_sin_regla=alert_without_rule "
    "alerta_con_regla=alert_with_rule base_insuficiente=insufficient_baseline alerta_volumen=volume_alert "
    "ventana_no_analizada=window_not_analyzed historico=history ilegible=unreadable sin_regla=alert_without_rule "
    "con_regla=alert_with_rule"
)
STATUSES = _pairs(
    "pendiente=pending aprobada=approved rechazada=rejected caducada=expired legitimo=legitimate "
    "confirmada_fuera=handled_elsewhere"
)
HISTORY_ACTIONS = {
    **STATUSES,
    **_pairs("aplicando=applying aplicada=applied retirada=withdrawn recordatorio=reminder asignada=assigned"),
    "no aplicada": "not_applied",
    "sin asignar": "unassigned",
}
ADMIN_ACTIONS = _pairs(
    "alta=add baja=remove cambio=change entrar=login salir=logout descarga=export desbloqueo=unlock activo=active"
) | {"cambio de clave": "password_change"}
ADMIN_OBJECTS = _pairs(
    "cliente=tenant conexion=connection servicio=service usuario=user sesion=session despliegue=deployment "
    "regla=rule informe=report"
)
_DETAIL_KEYS = _pairs(
    "nombre=name usar_llm=use_llm avisos=notifications tipo=type destino=destination conexion=connection rol=role "
    "clientes=tenants nota=note caduca=expires horas=hours motivo=reason forma=mode desde=since filas=rows "
    "cambian=changed activo=active contacto=contact"
)
SIGNALS = _pairs(
    "errores=errors muchas_rutas=many_paths sondeo=probing puerta_sensible=sensitive_path "
    "sin_estaticos=no_static_assets"
)
VERDICTS = _pairs("ataque=attack benigno=benign duda=unsure")
SETTINGS = {"inventario": "inventory", "instancia": "instance"}

# keys inside the JSON of a proposal. None of these words means two different things there.
PROPOSAL_DATA = {
    **SIGNALS,
    **RULE_FIELDS,
    **_pairs(
        "saltos=shifts senales=signals medidas=measurements cobertura=coverage casan=matches colateral=collateral "
        "colateral_sup=collateral_upper motivo=reason campo=field valor=value antes=before ahora=now efecto=effect "
        "peticiones=requests clientes=clients pct_cliente_mayor=top_client_pct rutas_distintas=distinct_paths "
        "pct_sondeo=pct_probing pct_estaticos=pct_static puerta=sensitive_path mitigadas=mitigated volumen=volume "
        "tipo=type mediana=median actores=actors nota=note contexto=context nombre=name rastreador=crawler "
        "rutas_muestra=sample_paths estados=statuses estado=status primera_vez=first_seen ignorados=ignored "
        "veredicto=verdict explicacion=explanation regla_vetada=vetoed_rule conjunto=rule_set reglas=rules "
        "errores=errors"
    ),
}
# texts that 0.4.0 wrote by itself, and their code in ``messages``
REASONS = {
    "ninguna combinación cubre el ataque sin tocar tráfico legítimo": "no_safe_combination",
    "el WAF de destino no puede expresar las condiciones que distinguen el ataque": "waf_cannot_express",
    "como casi todo viene de un solo cliente, encaja mejor un límite de peticiones por IP": "single_client_hint",
    "hay un despliegue en curso": "deployment_in_progress",
    "la regla tocaría a un actor conocido": "would_touch_known_actor",
    "el modelo cree que el tráfico es legítimo": "llm_says_legitimate",
    "ventana no analizada por volumen: posible ataque volumétrico": "window_too_large",
    "ventana no analizada: demasiados registros ilegibles": "window_unreadable",
    "sigue pendiente y el tráfico continúa": "history_still_pending",
    "fin del plazo aprobado": "history_term_over",
    "en el WAF": "history_in_waf",
    "se va a crear la regla en el WAF": "history_creating",
    "confirmada al revisar el WAF": "history_confirmed",
    "retirada del WAF": "history_withdrawn",
    "la regla no llegó a crearse": "history_never_created",
    "no debía estar en el WAF": "history_should_not_be_there",
    "puesta a mano en el WAF": "history_added_manually",
    "quitada a mano del WAF": "history_removed_manually",
    "Defiende que es un ataque": "debate_attack",
    "Defiende que es legítimo": "debate_legitimate",
}
VOLUME_REASON = re.compile(
    r"(las peticiones a|los fallos en|las peticiones)(?: (\S+))? se han multiplicado por ([\d,.]+) "
    r"frente a la misma hora de otros días"
)
KNOWN_ACTOR_REASON = re.compile(r"actor conocido: (.*)", re.DOTALL)


def admin_detail(text: str) -> str:
    """The free text of an administration audit line: only the names Centinela wrote itself."""
    names = "|".join(_DETAIL_KEYS)
    text = re.sub(rf"(^|, )({names})=", lambda m: f"{m[1]}{_DETAIL_KEYS[m[2]]}=", text)
    text = re.sub(r"\brole=(analista|lectura)\b", lambda m: f"role={ROLES[m[1]]}", text)
    text = re.sub(r"(notifications=[^ ]*(?: → [^ ]*)?)", lambda m: m[1].replace("consola", "console"), text)
    return text.replace("(nada)", "(nothing)")
