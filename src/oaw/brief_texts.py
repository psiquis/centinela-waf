"""The sentences of the brief written without a model, in English and Spanish.

They only say what the figures say. Each text is (English, Spanish); what goes in braces is already formatted in the
language of the brief.
"""

from __future__ import annotations

from typing import Any

_TEXTS: dict[str, tuple[str, str]] = {
    # who sends the traffic: completes "41% of the traffic ..." and "requests that ..."
    "ja4": ("connects with {value}", "se conecta con {value}"),
    "asn": ("comes from network {value}", "viene de la red {value}"),
    "ua": ("identifies itself as {value}", "se identifica como {value}"),
    "method": ("uses the method {value}", "usa el método {value}"),
    "path": ("goes to {value}", "va a {value}"),
    "and": (" and ", " y "),
    # the same, in plural
    "many_ja4": ("connect with {value}", "se conecten con {value}"),
    "many_asn": ("come from network {value}", "vengan de la red {value}"),
    "many_ua": ("identify themselves as {value}", "se identifiquen como {value}"),
    "many_method": ("use the method {value}", "usen el método {value}"),
    "many_path": ("go to {value}", "vayan a {value}"),
    # headline: the telling figure first, 65 characters if possible
    "head_door_errors": ("{pct} of {n} requests{to} fail", "Falla el {pct} de {n} peticiones{to}"),
    "head_door": ("{n} requests{to} in {minutes} minutes", "{n} peticiones{to} en {minutes} minutos"),
    "head_to": (" to {path}", " a {path}"),
    "head_mostly_to": (", mostly to {path},", ", casi todas a {path},"),
    "head_probing": (
        "{pct} of {n} requests probe missing pages",
        "El {pct} de {n} peticiones busca páginas inexistentes",
    ),
    "head_errors": ("{pct} of {n} requests end in a 4xx error", "El {pct} de {n} peticiones acaba en error 4xx"),
    "head_shift": (
        "{now} of the traffic now {who}; it was {before}",
        "El {now} del tráfico {who}; antes era el {before}",
    ),
    "head_new": ("{now} of the traffic now {who}, not seen before", "El {now} del tráfico {who}; antes no había nada"),
    "head_from": (", from {who}", ", desde {who}"),
    "head_ip": ("one IP", "una IP"),
    "head_ips": ("{n} IPs", "{n} IP"),
    "head_volume": ("{times}x the usual requests at this hour", "{times}x las peticiones habituales a esta hora"),
    "head_volume_path": (
        "{times}x the usual requests to {path} at this hour",
        "{times}x las peticiones habituales a {path} a esta hora",
    ),
    "head_volume_errors": (
        "{times}x the usual errors on {path} at this hour",
        "{times}x los errores habituales en {path} a esta hora",
    ),
    "head_plain": ("The traffic has changed with respect to the last days", "El tráfico ha cambiado respecto a los últimos días"),
    "head_too_big": ("Window not analyzed: too many records", "Ventana sin analizar: demasiados registros"),
    "head_unreadable": ("Window not analyzed: unreadable records", "Ventana sin analizar: registros ilegibles"),
    # what changed
    "shift": (
        "{now} of the traffic now {who}; over the last {days} days it was {before}.",
        "El {now} del tráfico {who}; en los últimos {days} días era el {before}.",
    ),
    "shift_new": (
        "{now} of the traffic now {who}; over the last {days} days there was none.",
        "El {now} del tráfico {who}; en los últimos {days} días no había nada.",
    ),
    "group": (
        "The group behind the alert made {n} requests in {minutes} minutes{clients}, and {pct} of them got a 4xx error.",
        "El grupo que causa la alerta hizo {n} peticiones en {minutes} minutos{clients}, y el {pct} acabó en error 4xx.",
    ),
    "group_ok": (
        "The group behind the alert made {n} requests in {minutes} minutes{clients}, and none got a 4xx error.",
        "El grupo que causa la alerta hizo {n} peticiones en {minutes} minutos{clients}, y ninguna acabó en error 4xx.",
    ),
    "group_clients": (" from {n} addresses", " desde {n} direcciones"),
    "group_client": (" from a single address", " desde una sola dirección"),
    "volume": (
        "There were {now} requests in this window; at this hour there are usually {usual}.",
        "En esta ventana hubo {now} peticiones; a esta hora suele haber {usual}.",
    ),
    "volume_path": (
        "{path} received {now} requests in this window; at this hour it usually receives {usual}.",
        "{path} recibió {now} peticiones en esta ventana; a esta hora suele recibir {usual}.",
    ),
    "volume_errors": (
        "{now} requests to {path} failed in this window; at this hour {usual} usually fail.",
        "Fallaron {now} peticiones a {path} en esta ventana; a esta hora suelen fallar {usual}.",
    ),
    "not_analyzed_volume": (
        "The window held more records than this service accepts, so nothing in it was analyzed. A flood of requests looks like this.",
        "La ventana traía más registros de los que admite este servicio, así que no se ha analizado nada. Una avalancha de peticiones tiene este aspecto.",
    ),
    "not_analyzed_unreadable": (
        "The records of this window could not be read, so nothing in it was analyzed. An attack in it would not raise any other alert.",
        "No se han podido leer los registros de esta ventana, así que no se ha analizado nada. Un ataque en ella no daría ninguna otra alerta.",
    ),
    # evidence that it is an attack
    "for_probing": (
        "{pct} of the requests ask for pages that do not exist, which is how a scanner searches.",
        "El {pct} de las peticiones pide páginas que no existen: así busca un escáner.",
    ),
    "for_errors": ("{pct} of the requests end in a 4xx error.", "El {pct} de las peticiones acaba en error 4xx."),
    "for_door": (
        "The group concentrates on {path}, a path marked as sensitive.",
        "El grupo se concentra en {path}, una ruta marcada como sensible.",
    ),
    "for_paths": (
        "{paths} different paths in {n} requests: nobody reads a site that way.",
        "{paths} rutas distintas en {n} peticiones: nadie lee un sitio así.",
    ),
    "for_no_static": (
        "{pct} of its requests are static files; a browser loads them with every page.",
        "El {pct} de sus peticiones son recursos estáticos; un navegador los carga con cada página.",
    ),
    "for_no_static_at_all": (
        "None of its requests is a static file; a browser loads them with every page.",
        "Ninguna de sus peticiones es un recurso estático; un navegador los carga con cada página.",
    ),
    "for_elsewhere_one": (
        "Another service of this client has an alert with the same origin around the same time.",
        "Otro servicio de este cliente tiene una alerta con el mismo origen a la misma hora.",
    ),
    "for_elsewhere": (
        "{n} other services of this client have an alert with the same origin around the same time.",
        "Otros {n} servicios de este cliente tienen una alerta con el mismo origen a la misma hora.",
    ),
    "for_5xx": (
        "{pct} of the responses are 5xx: the site itself is failing.",
        "El {pct} de las respuestas son 5xx: el propio sitio está fallando.",
    ),
    "for_volume": (
        "The volume is {times} times what is usual at this hour.",
        "El volumen es {times} veces el habitual a esta hora.",
    ),
    # evidence that it is not
    "against_volume": (
        "Only the volume is out of the ordinary: nothing in the behaviour of the visitors points to an attack.",
        "Solo el volumen se sale de lo normal: nada en el comportamiento de los visitantes apunta a un ataque.",
    ),
    "against_spread": (
        "The requests come from {clients} addresses and the busiest one makes {pct} of them, as with ordinary visitors.",
        "Las peticiones vienen de {clients} direcciones y la más activa hace el {pct}, como ocurre con visitantes normales.",
    ),
    "against_static": (
        "{pct} of its requests are static files, as when a browser loads a page.",
        "El {pct} de sus peticiones son recursos estáticos, como cuando un navegador carga una página.",
    ),
    "against_ok": (
        "Only {pct} of the requests end in a 4xx error.",
        "Solo el {pct} de las peticiones acaba en error 4xx.",
    ),
    "against_all_ok": ("None of the requests ends in a 4xx error.", "Ninguna petición acaba en error 4xx."),
    "against_small": ("The group is only {pct} of the window.", "El grupo es solo el {pct} de la ventana."),
    "against_known": (
        "A known actor of this service is active in the same window.",
        "En la misma ventana hay actividad de un actor conocido de este servicio.",
    ),
    "against_deployment": (
        "A deployment window is open for this service.",
        "Este servicio tiene abierta una ventana de despliegue.",
    ),
    # innocent explanations
    "why_release": ("A new version of an app or of a browser.", "Una versión nueva de una app o de un navegador."),
    "release_deploying": (
        "A deployment is under way: check with the team before anything else.",
        "Hay un despliegue en marcha: consulta con el equipo antes de nada.",
    ),
    "release_probing": (
        "An app does not look for pages that do not exist, and {pct} of these requests do.",
        "Una app no busca páginas que no existen, y el {pct} de estas peticiones sí.",
    ),
    "release_possible": (
        "A faulty release also fails over and over: ask whether one went out in the last hours.",
        "Una versión defectuosa también falla una y otra vez: pregunta si ha salido alguna en las últimas horas.",
    ),
    "release_fits": (
        "It fits: many addresses, new software and few errors. Ask whether one went out in the last hours.",
        "Encaja: muchas direcciones, software nuevo y pocos errores. Pregunta si ha salido alguna en las últimas horas.",
    ),
    "why_crawler": ("A search engine crawler ({network}).", "El rastreador de un buscador ({network})."),
    "crawler": (
        "The network is one that crawlers use, which does not prove that this is one: verify it by reverse DNS.",
        "Es una red que usan los rastreadores, pero eso no prueba que este lo sea: verifícalo con DNS inverso.",
    ),
    "why_scan": (
        "A contracted security test, a monitoring tool or the integration of a partner.",
        "Una prueba de seguridad contratada, una herramienta de monitorización o la integración de un proveedor.",
    ),
    "scan": (
        "Everything comes from very few addresses: check whose they are.",
        "Todo viene de muy pocas direcciones: comprueba de quién son.",
    ),
    "why_office": (
        "An office or a mobile operator behind one exit.",
        "Una oficina o un operador móvil tras una misma salida.",
    ),
    "office_likely": (
        "Many addresses of one network with an ordinary browser: it fits.",
        "Muchas direcciones de una misma red con un navegador corriente: encaja.",
    ),
    "why_campaign": ("A marketing campaign or a peak of visits.", "Una campaña de marketing o un pico de visitas."),
    "campaign_volume": (
        "It fits: more requests without a change of behaviour. Ask whether something was published or sent.",
        "Encaja: más peticiones sin cambio de comportamiento. Pregunta si se ha publicado o enviado algo.",
    ),
    "campaign_errors": (
        "Visitors of a campaign find what they came for: {pct} of 4xx errors does not fit.",
        "Quien llega por una campaña encuentra lo que busca: un {pct} de errores 4xx no encaja.",
    ),
    "campaign_possible": (
        "The error rate is low, so it cannot be ruled out: check the origin of the visits.",
        "La tasa de error es baja, así que no se puede descartar: comprueba de dónde vienen las visitas.",
    ),
    # the rule
    "rule_one": (
        "The rule matches the requests that {who}: {coverage} of the excess over the usual traffic.",
        "La regla recoge las peticiones que {who}: el {coverage} del exceso sobre el tráfico habitual.",
    ),
    "rule_many": (
        "The rule matches the requests that {who}, all at once: {coverage} of the excess over the usual traffic.",
        "La regla recoge las peticiones que {who}, todo a la vez: el {coverage} del exceso sobre el tráfico habitual.",
    ),
    "rule_one_failures": (
        "The rule matches the requests that {who}: {coverage} of the failed requests in excess of the usual ones.",
        "La regla recoge las peticiones que {who}: el {coverage} de las peticiones fallidas que sobran sobre lo habitual.",
    ),
    "rule_many_failures": (
        "The rule matches the requests that {who}, all at once: {coverage} of the failed requests in excess of the usual ones.",
        "La regla recoge las peticiones que {who}, todo a la vez: el {coverage} de las peticiones fallidas que sobran sobre lo habitual.",
    ),
    "rule_narrower": (
        "Requests that {who}, without asking for anything else, would have included up to {pct} of past traffic: that is why the rest is needed.",
        "Las peticiones que {who}, sin pedir nada más, habrían incluido hasta el {pct} del tráfico pasado: por eso hace falta el resto.",
    ),
    "rule_set": (
        "It is one of {n} rules for the same case: none is enough alone.",
        "Es una de {n} reglas para el mismo caso: ninguna basta por sí sola.",
    ),
    "impact_none": (
        "No request of the last {days} days would have matched; counting the uncertainty, at most {pct} of the traffic.",
        "Ninguna petición de los últimos {days} días habría coincidido; contando la incertidumbre, como mucho el {pct} del tráfico.",
    ),
    "rate_limit_first": (
        "It comes from very few addresses ({n}): a limit of requests per address is the first measure, and this rule the second.",
        "Viene de muy pocas direcciones ({n}): lo primero es un límite de peticiones por dirección, y esta regla lo segundo.",
    ),
    "impact_network": (
        "Of what {network} sent in the last {days} days, {pct} would have matched.",
        "De lo que envió {network} en los últimos {days} días, habría coincidido el {pct}.",
    ),
    "impact_network_unknown": (
        "{network} sent nothing in the last {days} days, so there is no saying how many of its users the rule would reach.",
        "{network} no envió nada en los últimos {days} días, así que no se sabe a cuántos de sus usuarios alcanzaría la regla.",
    ),
    "impact_network_only": (
        "Beyond the network, no condition sets this traffic apart from what that network already did.",
        "Aparte de la red, ninguna condición distingue este tráfico de lo que esa red ya hacía.",
    ),
    "impact_shared_egress": (
        "Warning: {network} is a shared exit (VPN or private relay). Unrelated people arrive through the same addresses, and a rule or a limit per address can reach them.",
        "Atención: {network} es una salida compartida (VPN o relé privado). Personas sin relación llegan por las mismas direcciones, y una regla o un límite por dirección puede alcanzarlas.",
    ),
    "against_shared_egress": (
        "It comes through {network}, a shared exit that ordinary visitors also use.",
        "Llega a través de {network}, una salida compartida que también usan visitantes corrientes.",
    ),
    "few_clients_hint": (
        "Almost everything comes from very few addresses: a rate limit, or a temporary block of them, fits better than a rule.",
        "Casi todo viene de muy pocas direcciones: encaja mejor un límite de peticiones, o un bloqueo temporal de ellas, que una regla.",
    ),
    "impact_no_history": (
        "This combination did not appear in the last {days} days. That is a lack of history, not proof that it is harmless: the {pct} at most comes from how long the history is.",
        "Esta combinación no apareció en los últimos {days} días. Eso es falta de historia, no prueba de que sea inocua: el {pct} como mucho sale de lo larga que es la historia.",
    ),
    "impact": (
        "At most {pct} of the traffic of the last {days} days would have matched.",
        "Como mucho, habría coincidido el {pct} del tráfico de los últimos {days} días.",
    ),
    "impact_log": (
        "The rule only records what it matches: visitors do not notice it.",
        "La regla solo registra lo que coincide: los visitantes no lo notan.",
    ),
    "impact_challenge": (
        "Whoever matches by mistake gets a challenge, which an app or an integration cannot pass.",
        "Quien coincida por error recibe una comprobación; una app o una integración no puede superarla.",
    ),
    "impact_block": (
        "Whoever matches by mistake is left out of the site.",
        "Quien coincida por error se queda fuera del sitio.",
    ),
    # why there is no rule and what to do instead
    "no_safe_combination": (
        "No combination of conditions isolates this traffic without touching ordinary visits. A rate limit on the affected paths fits better.",
        "Ninguna combinación de condiciones aísla este tráfico sin tocar visitas normales. Encaja mejor un límite de peticiones en las rutas afectadas.",
    ),
    "waf_cannot_express": (
        "What sets this traffic apart cannot be written as a rule in this WAF. Use another control of the WAF, such as a rate limit on the affected paths.",
        "Lo que distingue este tráfico no se puede escribir como regla en este WAF. Usa otro control del WAF, como un límite de peticiones en las rutas afectadas.",
    ),
    "deployment_in_progress": (
        "A deployment window is open, so no rule is proposed: a new version changes the traffic. Check with the team that is deploying.",
        "Hay abierta una ventana de despliegue y por eso no se propone regla: una versión nueva cambia el tráfico. Consulta con el equipo que despliega.",
    ),
    "single_client_hint": (
        "Almost everything comes from one address: a rate limit, or a temporary block of that address, fits better than a rule.",
        "Casi todo viene de una sola dirección: encaja mejor un límite de peticiones, o un bloqueo temporal de esa dirección, que una regla.",
    ),
    "no_identity": (
        "The logs of this service carry neither the network nor the fingerprint of the client, so its traffic can hardly be isolated. Add one of the two fields to the source.",
        "Los registros de este servicio no traen ni la red ni la huella del cliente, así que casi nunca se puede aislar su tráfico. Añade uno de los dos campos a la fuente.",
    ),
    "would_touch_known_actor": (
        "A rule would also reach a known actor of this service. Decide first whether that actor is the one causing the alert.",
        "Una regla alcanzaría también a un actor conocido de este servicio. Decide antes si es ese actor el que causa la alerta.",
    ),
    "rule_hits_visitors": (
        "The rule that would isolate it also matches clients that load the site as a browser does. Limit the requests to the affected paths instead.",
        "La regla que lo aislaría también coincide con clientes que cargan el sitio como un navegador. Limita en su lugar las peticiones a las rutas afectadas.",
    ),
    "crawler_network": (
        "Most of it comes from the network of a known crawler, and blocking it would take the site out of its search engine. Verify the crawler and slow it down from its own settings.",
        "La mayor parte viene de la red de un rastreador conocido, y bloquearlo sacaría el sitio de su buscador. Verifica el rastreador y redúcelo desde su propia configuración.",
    ),
    "not_confirmed_recent_days": (
        "The rule that fitted the older days also matches visits of the last ones. Look at what that traffic is before writing it by hand.",
        "La regla que encajaba con los días antiguos coincide también con visitas de los últimos. Mira qué es ese tráfico antes de escribirla a mano.",
    ),
    "no_history_common": (
        "On this site traffic never seen arrives every day, so not having seen this one proves nothing. Check who it is before blocking it.",
        "En este sitio llega a diario tráfico nunca visto, así que no haber visto este no demuestra nada. Comprueba quién es antes de bloquearlo.",
    ),
    "new_client_version": (
        "It may be a new version of an app or a browser that fails. Ask whoever publishes it before writing any rule.",
        "Puede ser una versión nueva de una app o de un navegador que falla. Pregunta a quien la publica antes de escribir ninguna regla.",
    ),
    "shared_network": (
        "It looks like many people behind one network, such as an office, and a rule would leave all of them out. Contact that network, or limit the requests per address.",
        "Parece mucha gente tras una misma red, como una oficina, y una regla los dejaría fuera a todos. Contacte con esa red o limite las peticiones por dirección.",
    ),
    "volume_only": (
        "The volume alone does not say who is behind it, so there is nothing to write a rule with. If it is not a campaign, use the rate limit or the DDoS protection of the WAF.",
        "El volumen por sí solo no dice quién está detrás, así que no hay con qué escribir una regla. Si no es una campaña, usa el límite de peticiones o la protección DDoS del WAF.",
    ),
    "not_analyzed": (
        "Without data there is no rule to propose. Look at this window directly in the WAF or in the SIEM.",
        "Sin datos no hay regla que proponer. Mira esta ventana directamente en el WAF o en el SIEM.",
    ),
    "no_rule": (
        "No rule is proposed for this alert. Look at the traffic in the SIEM before taking any measure.",
        "No se propone ninguna regla para esta alerta. Mira el tráfico en el SIEM antes de tomar ninguna medida.",
    ),
    # before approving
    "check_siem": (
        "Search the SIEM for the requests that {who}: none should belong to a customer, a partner or an internal tool.",
        "Busca en el SIEM las peticiones que {who}: ninguna debería ser de un cliente, un proveedor o una herramienta interna.",
    ),
    "check_door": (
        "Look for requests of this group to {path} that did succeed: those accounts need attention whatever is decided about the rule.",
        "Busca peticiones de este grupo a {path} que sí tuvieran éxito: esas cuentas necesitan atención, se decida lo que se decida sobre la regla.",
    ),
    "check_release": (
        "Ask whether a new version of an app or of the site went out in the last hours.",
        "Pregunta si en las últimas horas ha salido una versión nueva de una app o del sitio.",
    ),
    "check_challenge": (
        "Confirm that no app or integration sends requests like these: it could not pass the challenge.",
        "Confirma que ninguna app o integración envía peticiones como estas: no podría superar la comprobación.",
    ),
    "check_known": (
        "Check that the known actor active in this window is not the one causing the alert.",
        "Comprueba que el actor conocido activo en esta ventana no es el que causa la alerta.",
    ),
    "check_origin": (
        "Check the health of the origin server: it is answering with 5xx errors.",
        "Comprueba el estado del servidor de origen: está respondiendo con errores 5xx.",
    ),
    "check_campaign": (
        "Ask whether a campaign, a mailing or a publication explains the peak.",
        "Pregunta si una campaña, un envío o una publicación explica el pico.",
    ),
    "check_window": (
        "Open this window in the WAF or in the SIEM and look at the volume and at the main sources.",
        "Abre esta ventana en el WAF o en el SIEM y mira el volumen y los principales orígenes.",
    ),
    # if nobody does anything
    "ignored_rule": (
        "Nothing is stopped until somebody approves the rule: this traffic keeps reaching the site.",
        "Nada se detiene hasta que alguien apruebe la regla: este tráfico sigue llegando al sitio.",
    ),
    "ignored": (
        "Nothing is stopped: this traffic keeps reaching the site while it lasts.",
        "Nada se detiene: este tráfico sigue llegando al sitio mientras dure.",
    ),
    "ignored_window": (
        "Nobody will know whether there was an attack in that window.",
        "Nadie sabrá si hubo un ataque en esa ventana.",
    ),
}  # fmt: skip


def say(language: str, key: str, **values: Any) -> str:
    return _TEXTS[key][1 if language == "es" else 0].format(**values)
