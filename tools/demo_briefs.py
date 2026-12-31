"""The briefs of the static demo, in English and Spanish, with the shape that GET /api/proposals/<id> answers.

They are written by hand over the figures of tools/build_static_demo.py: no model has been asked. A real server
writes each one in the language of the client; the demo carries both, so that the page is whole in either.
"""

from __future__ import annotations

from typing import Any

LOCAL, HOSTED = ("local", "ollama", "qwen4:35b"), ("claude", "anthropic", "claude-opus-5-6")
ROLES = {"traffic": LOCAL, "advocate": HOSTED, "rule": LOCAL}
Text = tuple[str, str]  # English, Spanish

STRONG, MODERATE, WEAK = "strong", "moderate", "weak"
FOR, AGAINST = "for", "against"


def brief(
    verdict: str, confidence: str, headline: Text, changed: Text, evidence: list[tuple[str, str, Text]], *,
    others: list[tuple[str, Text, Text]] = (), why: Text | None = None, impact: Text | None = None,  # type: ignore[assignment]
    no_rule: Text | None = None, checks: list[Text] = (), ignored: Text | None = None, model: bool = True,  # type: ignore[assignment]
) -> list[dict[str, Any]]:  # fmt: skip
    connection, provider, name = HOSTED if model else ("", "", "")

    def one(i: int) -> dict[str, Any]:
        return {
            "language": ("en", "es")[i],
            "source": {"kind": "model" if model else "engine", "model": name, "connection": connection, "provider": provider},
            "grounded": True, "sentences_removed": 0, "fields_from_engine": [],
            "verdict": verdict, "confidence": confidence, "headline": headline[i], "what_changed": changed[i],
            "evidence": [{"weight": w, "side": side, "point": point[i]} for w, side, point in evidence],
            "innocent_explanations": [{"likelihood": k, "hypothesis": h[i], "assessment": a[i]} for k, h, a in others],
            "rule_rationale": why and why[i], "impact": impact and impact[i], "no_rule_note": no_rule and no_rule[i],
            "before_approving": [x[i] for x in checks], "if_ignored": ignored and ignored[i],
        }  # fmt: skip

    return [one(0), one(1)]


_VERDICT = {
    "attack": ("{n} of {of} reviewers say it is an attack", "{n} de {of} revisores dicen que es un ataque"),
    "unsure": ("the {of} reviewers do not agree", "los {of} revisores no se ponen de acuerdo"),
    "benign": ("{n} of {of} reviewers say it is legitimate", "{n} de {of} revisores dicen que es legítimo"),
}
_CONFIDENCE = {
    "high": ("the evidence of the engine is strong", "los indicios del motor son sólidos"),
    "medium": ("the evidence of the engine is moderate", "los indicios del motor son moderados"),
    "low": ("the evidence is not conclusive", "los indicios no son concluyentes"),
}
Review = tuple[str, str, str, int, list[Text]]  # verdict, confidence, whether the rule holds, milliseconds, reasons


def panel(verdict: str, confidence: str, reviews: dict[str, Review], *, against: Text | None = None) -> list[Any]:
    votes = {v: sum(r[0] == v for r in reviews.values()) for v in ("attack", "benign", "unsure")}

    def one(i: int) -> dict[str, Any]:
        said = _VERDICT[verdict][i].format(n=votes[verdict], of=len(reviews))
        return {
            "state": "done", "deadline": None, "verdict": verdict, "confidence": confidence,
            "votes": {**votes, "abstained": 0}, "weighted": False, "advises_against": against is not None,
            "derivation": [
                {"code": f"panel_verdict_{verdict}", "params": {"votes": votes[verdict], "answered": len(reviews)},
                 "message": said},
                {"code": f"panel_confidence_{confidence}", "params": {}, "message": _CONFIDENCE[confidence][i]},
            ],
            "advice": [{"code": "", "params": {}, "message": against[i]}] if against else [],
            "reviewers": [
                {"role": role, "connection": ROLES[role][0], "provider": ROLES[role][1], "model": ROLES[role][2],
                 "state": "answered", "verdict": r[0], "confidence": r[1], "rule_ok": r[2], "latency_ms": r[3],
                 "reasons": [x[i] for x in r[4]], "sentences_removed": 0, "weight": 1.0, "error": None}
                for role, r in reviews.items()
            ],
            "writer": {"connection": HOSTED[0], "provider": HOSTED[1], "model": HOSTED[2], "state": "answered",
                       "latency_ms": 5200, "error": None},
        }  # fmt: skip

    return [one(0), one(1)]


# key of the alert -> (the brief in both languages, the panel in both or None)
BRIEFS: dict[str, tuple[list[Any], list[Any] | None]] = {
    "stuffing": (
        brief(
            "attack", "high",
            ("One network jumped from 0.2% to 58% of traffic and is failing logins",
             "Una red ha pasado del 0,2 % al 58 % del tráfico y falla al iniciar sesión"),
            ("This network was almost absent from the shop. In this window it sent 58% of 4,200 requests, nearly all "
             "from one scripted client, and 64% of the traffic went to the login path. 62% of responses were 4xx "
             "errors, which is what password stuffing looks like from the server side.",
             "Esta red apenas aparecía en la tienda. En esta ventana ha enviado el 58 % de las 4200 peticiones, casi "
             "todas desde un mismo cliente automatizado, y el 64 % del tráfico ha ido a la ruta de acceso. El 62 % de "
             "las respuestas son errores 4xx: así se ve desde el servidor una prueba masiva de contraseñas."),
            [(STRONG, FOR, ("Network, client and path rose together: from 0.2%, 1.1% and 3.1% to 58%, 57% and 64%.",
                            "Red, cliente y ruta han subido a la vez: del 0,2 %, 1,1 % y 3,1 % al 58 %, 57 % y 64 %.")),
             (STRONG, FOR, ("62% of responses are 4xx, on a path marked as sensitive.",
                            "El 62 % de las respuestas son 4xx, en una ruta marcada como sensible.")),
             (MODERATE, FOR, ("The same fingerprint and network hit 1 other service at the same time.",
                              "La misma huella y red ha llegado a la vez a 1 servicio más.")),
             (WEAK, AGAINST, ("66 source IPs is few. One company could own them all.",
                              "66 IP de origen son pocas. Podrían ser todas de una misma empresa."))],
            others=[("unlikely", ("A partner integration.", "Una integración de un socio."),
                     ("Unlikely. It could log in from few addresses like this, but it would not fail this often.",
                      "Poco probable. Podría iniciar sesión desde pocas direcciones, pero no fallaría tanto.")),
                    ("unlikely", ("A new app release.", "Una versión nueva de la aplicación."),
                     ("Unlikely. It would raise logins on many networks at once, not on one.",
                      "Poco probable. Aumentaría los accesos en muchas redes a la vez, no en una."))],
            why=("No condition is enough alone: the network hosts ordinary servers, the script has honest users, and "
                 "everyone needs the login path. Together they isolate this traffic and cover 91% of the excess.",
                 "Ninguna condición basta por sí sola: en la red hay servidores corrientes, el script tiene usuarios "
                 "legítimos y todo el mundo necesita la ruta de acceso. Juntas aíslan este tráfico y cubren el 91 % "
                 "del exceso."),
            impact=("At most 0.094% of the traffic of the last 7 days would have matched. The first action only logs, "
                    "so no customer is affected yet.",
                    "Habría coincidido como máximo el 0,094 % del tráfico de los últimos 7 días. La primera acción solo "
                    "registra, así que todavía no afecta a ningún cliente."),
            checks=[("Ask the client whether a partner logs in from this network.",
                     "Pregunte al cliente si algún socio inicia sesión desde esta red."),
                    ("Look in the SIEM for logins from it that succeeded.",
                     "Busque en el SIEM accesos correctos desde ella."),
                    ("Check that no earlier rule in the zone allows this traffic.",
                     "Compruebe que ninguna regla anterior de la zona permite este tráfico.")],
            ignored=("The attempts go on, and each reused password that works opens a customer account.",
                     "Los intentos continúan, y cada contraseña reutilizada que funcione abre una cuenta de cliente."),
        ),
        panel("attack", "high", {
            "traffic": ("attack", "high", "n/a", 6100, [
                ("The mix changed in three fields at once and the errors are on the login.",
                 "El reparto ha cambiado en tres campos a la vez y los errores están en el acceso."),
                ("One network explains 58% of the window. Before, it was 0.2%.",
                 "Una red explica el 58 % de la ventana. Antes era el 0,2 %.")]),
            "advocate": ("attack", "medium", "yes", 3400, [
                ("No honest use explains a 62% failure rate.", "Ningún uso legítimo explica un 62 % de fallos."),
                ("A partner with an expired password would retry one account, not raise the errors of the whole service.",
                 "Un socio con la contraseña caducada reintentaría una cuenta, no subiría los errores de todo el "
                 "servicio.")]),
            "rule": ("attack", "high", "yes", 5800, [
                ("The rule is sound: the three conditions hold the collateral at 0.094%.",
                 "La regla es sólida: las tres condiciones dejan el daño colateral en el 0,094 %."),
                ("Dropping the path condition was tried and touched too much past traffic.",
                 "Se probó a quitar la condición de la ruta y tocaba demasiado tráfico anterior.")]),
        }),
    ),
    "api": (
        brief(
            "attack", "medium",
            ("API calls went from 34% to 83% of traffic, driven by one network",
             "Las llamadas a la API pasan del 34 % al 83 % del tráfico por una sola red"),
            ("The API received 83% of 11,800 requests, against 34% on a normal window. One network explains most of it: "
             "it went from 6.1% to 47%. 62% of responses were 4xx errors.",
             "La API ha recibido el 83 % de las 11 800 peticiones, frente al 34 % de una ventana normal. Una red "
             "explica la mayor parte: ha pasado del 6,1 % al 47 %. El 62 % de las respuestas son errores 4xx."),
            [(STRONG, FOR, ("62% of responses are 4xx, on a path marked as sensitive.",
                            "El 62 % de las respuestas son 4xx, en una ruta marcada como sensible.")),
             (MODERATE, FOR, ("The same source is on 1 other service at the same time.",
                              "El mismo origen está a la vez en 1 servicio más.")),
             (MODERATE, AGAINST, ("The network was already a customer: 6.1% of the usual traffic.",
                                  "La red ya era cliente: el 6,1 % del tráfico habitual."))],
            others=[("possible", ("An integration that has gone wrong.", "Una integración que se ha estropeado."),
                     ("Possible. A client retrying with an expired token fails like this, but it does not reach a second "
                      "service.",
                      "Posible. Un cliente que reintenta con un token caducado falla así, pero no llega a un segundo "
                      "servicio."))],
            why=("The network alone would touch its regular users, and the path alone everyone. Together they cover 78% "
                 "of the excess.",
                 "La red por sí sola tocaría a sus usuarios habituales, y la ruta sola, a todos. Juntas cubren el 78 % "
                 "del exceso."),
            impact=("At most 0.366% of the traffic of the last 7 days would have matched. Those visitors would see a "
                    "challenge.",
                    "Habría coincidido como máximo el 0,366 % del tráfico de los últimos 7 días. Esos visitantes verían "
                    "una comprobación."),
            checks=[("Ask the client which integrations use this network.",
                     "Pregunte al cliente qué integraciones usan esta red."),
                    ("Check in the SIEM whether its requests carry valid credentials.",
                     "Compruebe en el SIEM si sus peticiones llevan credenciales válidas.")],
            ignored=("The API keeps serving errors to one network that sends 47% of the traffic.",
                     "La API sigue respondiendo con errores a una red que envía el 47 % del tráfico."),
        ),
        panel("attack", "medium", {
            "traffic": ("attack", "high", "n/a", 7300, [
                ("The errors rose with the share of one network.", "Los errores han subido con el peso de una red.")]),
            "advocate": ("unsure", "medium", "yes", 3900, [
                ("The network was there before: it could be an integration in trouble.",
                 "La red ya estaba: podría ser una integración con problemas.")]),
            "rule": ("attack", "medium", "yes", 6200, [
                ("Two conditions are enough and leave the regular API traffic out.",
                 "Con dos condiciones basta y el tráfico normal de la API queda fuera.")]),
        }),
    ),
    "checkout": (
        brief(
            "unsure", "low",
            ("Requests to checkout are 7.4 times the usual, with no single source",
             "Las peticiones al pago son 7,4 veces lo habitual, sin un origen claro"),
            ("The checkout received 9,100 requests, against a median of 1,230 at this time of day. They come from 2,950 "
             "addresses and the mix of networks and browsers has not changed.",
             "El pago ha recibido 9100 peticiones, frente a una mediana de 1230 a esta hora del día. Llegan desde 2950 "
             "direcciones y el reparto de redes y navegadores no ha cambiado."),
            [(MODERATE, FOR, ("The volume is 7.4 times the median of this hour.",
                              "El volumen es 7,4 veces la mediana de esta hora.")),
             (MODERATE, AGAINST, ("Almost no errors: 0.05% of responses are 4xx.",
                                  "Casi no hay errores: el 0,05 % de las respuestas son 4xx.")),
             (MODERATE, AGAINST, ("2,950 addresses with the usual mix look like real visitors.",
                                  "2950 direcciones con el reparto habitual parecen visitantes reales."))],
            others=[("likely", ("A sale or a campaign.", "Una venta especial o una campaña."),
                     ("Likely. It fills the checkout from everywhere and without errors.",
                      "Probable. Llena el pago desde todas partes y sin errores."))],
            no_rule=("No rule is proposed: nothing sets this traffic apart from that of a customer. If the service "
                     "suffers, limit the rate of the checkout in the WAF.",
                     "No se propone ninguna regla: nada distingue este tráfico del de un cliente. Si el servicio se "
                     "resiente, limite en el WAF la frecuencia de peticiones al pago."),
            checks=[("Ask the client whether a campaign is running.", "Pregunte al cliente si tiene una campaña en marcha."),
                    ("Compare the orders completed with those of a normal day.",
                     "Compare los pedidos terminados con los de un día normal.")],
            ignored=("If it is a sale, nothing. If not, the checkout may slow down for customers.",
                     "Si es una venta especial, nada. Si no, el pago puede ir más lento para los clientes."),
        ),
        panel("unsure", "low", {
            "traffic": ("unsure", "medium", "n/a", 5900, [
                ("Only the volume changed. The mix is the usual one.", "Solo cambia el volumen. El reparto es el habitual.")]),
            "advocate": ("benign", "medium", "n/a", 3100, [
                ("A campaign explains it: many addresses and hardly any errors.",
                 "Una campaña lo explica: muchas direcciones y apenas errores.")]),
            "rule": ("unsure", "low", "n/a", 4800, [
                ("There is no combination that isolates it.", "No hay ninguna combinación que lo aísle.")]),
        }),
    ),
    "failures": (
        brief(
            "attack", "medium",
            ("Failed logins are 12.6 times the usual, spread over 410 addresses",
             "Los accesos fallidos son 12,6 veces lo habitual, desde 410 direcciones"),
            ("The login of the API gave 1,630 errors, against a median of 129 at this time of day. 71% of the 2,300 "
             "requests failed. No network or tool stands out.",
             "El acceso de la API ha dado 1630 errores, frente a una mediana de 129 a esta hora del día. Ha fallado el "
             "71 % de las 2300 peticiones. No destaca ninguna red ni herramienta."),
            [(STRONG, FOR, ("Failures are 12.6 times the median of this hour.",
                            "Los fallos son 12,6 veces la mediana de esta hora.")),
             (MODERATE, FOR, ("It has been seen in 5 windows in a row.", "Se ha visto en 5 ventanas seguidas.")),
             (WEAK, AGAINST, ("410 addresses without a common trait could be customers locked out.",
                              "410 direcciones sin nada en común podrían ser clientes que no consiguen entrar."))],
            others=[("possible", ("A failure of the login service.", "Un fallo del servicio de acceso."),
                     ("Possible. It would also fail for everyone, so the successful logins would drop.",
                      "Posible. También fallaría para todos, así que bajarían los accesos correctos."))],
            no_rule=("No rule is proposed: the failures have no network, tool or path of their own. Limiting failed "
                     "logins per account works better here.",
                     "No se propone ninguna regla: los fallos no tienen una red, herramienta o ruta propias. Aquí "
                     "funciona mejor limitar los accesos fallidos por cuenta."),
            checks=[("Check that the login service is healthy.", "Compruebe que el servicio de acceso funciona."),
                    ("Look for accounts with many failures and then a success.",
                     "Busque cuentas con muchos fallos y después un acceso correcto.")],
            ignored=("Accounts with reused passwords stay exposed.",
                     "Las cuentas con contraseñas reutilizadas siguen expuestas."),
        ),
        panel("attack", "medium", {
            "traffic": ("attack", "medium", "n/a", 6400, [
                ("Failures grew and the rest of the traffic did not.", "Han crecido los fallos y el resto del tráfico no.")]),
            "advocate": ("unsure", "medium", "n/a", 3600, [
                ("A broken login would look the same from here.", "Un acceso estropeado se vería igual desde aquí.")]),
            "rule": ("attack", "medium", "n/a", 5100, [
                ("Not proposing a rule is right: any condition would lock customers out.",
                 "Es correcto no proponer regla: cualquier condición dejaría fuera a clientes.")]),
        }),
    ),
    "scraper": (
        brief(
            "unsure", "medium",
            ("A scraper from one network makes 31% of the visits to the blog",
             "Un rastreador de una sola red hace el 31 % de las visitas al blog"),
            ("A scraping tool that was not there now makes 31% of 1,900 requests, and the search went from 9% to 42% of "
             "the traffic. It loads no images or styles.",
             "Una herramienta de rastreo que no estaba hace ahora el 31 % de las 1900 peticiones, y el buscador ha "
             "pasado del 9 % al 42 % del tráfico. No carga imágenes ni estilos."),
            [(MODERATE, FOR, ("Nearly every request asks for a different page.",
                              "Casi todas las peticiones van a una página distinta.")),
             (MODERATE, AGAINST, ("Only 7% of responses are 4xx: it finds what it asks for.",
                                  "Solo el 7 % de las respuestas son 4xx: encuentra lo que pide."))],
            others=[("possible", ("A search engine or an archive.", "Un buscador o un archivo web."),
                     ("Possible, although most of them say who they are.", "Posible, aunque la mayoría se identifica."))],
            why=("The tool alone could be a researcher; from this network it covers 66% of the excess.",
                 "La herramienta por sí sola podría ser de un investigador; desde esta red cubre el 66 % del exceso."),
            impact=("At most 0.03% of the traffic of the last 7 days would have matched.",
                    "Habría coincidido como máximo el 0,03 % del tráfico de los últimos 7 días."),
            checks=[("Ask the client whether they mind the blog being copied.",
                     "Pregunte al cliente si le importa que copien el blog.")],
            ignored=("The blog is copied. There is no risk for its visitors.",
                     "Copian el blog. No hay riesgo para sus visitantes."),
        ),
        panel("unsure", "medium", {
            "traffic": ("unsure", "medium", "n/a", 5700, [
                ("It is automated, but it breaks nothing.", "Es automático, pero no rompe nada.")]),
            "advocate": ("unsure", "medium", "yes", 3300, [
                ("Reading public pages is not an attack.", "Leer páginas públicas no es un ataque.")]),
            "rule": ("attack", "low", "yes", 5400, [
                ("The rule touches almost nothing else.", "La regla no toca casi nada más.")]),
        }),
    ),
    "booking": (
        brief(
            "attack", "high",
            ("One network now sends most of the POST requests to the booking API",
             "Una sola red envía la mayoría de las peticiones POST a la API de reservas"),
            ("POST requests went from 12% to 86% of 7,600, and a network that had never been seen sends 74% of the "
             "traffic. 62% of responses were 4xx errors.",
             "Las peticiones POST han pasado del 12 % al 86 % de 7600, y una red que no se había visto nunca envía el "
             "74 % del tráfico. El 62 % de las respuestas son errores 4xx."),
            [(STRONG, FOR, ("A network that was at 0% sends 74% of the traffic.",
                            "Una red que estaba en el 0 % envía el 74 % del tráfico.")),
             (STRONG, FOR, ("62% of responses are 4xx, on a path marked as sensitive.",
                            "El 62 % de las respuestas son 4xx, en una ruta marcada como sensible.")),
             (WEAK, AGAINST, ("Only 26 source IPs: it could be one new customer.",
                              "Solo 26 IP de origen: podría ser un cliente nuevo."))],
            others=[("unlikely", ("A new travel agency connected to the API.", "Una agencia nueva conectada a la API."),
                     ("Unlikely. It would search before booking, and here almost everything is POST.",
                      "Poco probable. Buscaría antes de reservar, y aquí casi todo es POST."))],
            why=("Network, method and path together cover 97% of the excess and leave the searches of real agencies out.",
                 "Red, método y ruta juntos cubren el 97 % del exceso y dejan fuera las búsquedas de agencias reales."),
            impact=("At most 0.158% of the traffic of the last 7 days would have matched.",
                    "Habría coincidido como máximo el 0,158 % del tráfico de los últimos 7 días."),
            checks=[("Ask the client whether an agency started this week.",
                     "Pregunte al cliente si ha empezado alguna agencia esta semana."),
                    ("Look for bookings from this network that were confirmed.",
                     "Busque reservas confirmadas desde esta red.")],
            ignored=("The attempts go on and may hold seats or test cards.",
                     "Los intentos continúan y pueden retener plazas o probar tarjetas."),
        ),
        panel("attack", "high", {
            "traffic": ("attack", "high", "n/a", 6600, [
                ("Four fields moved at once, from almost nothing.", "Se han movido cuatro campos a la vez, desde casi nada.")]),
            "advocate": ("attack", "medium", "yes", 3700, [
                ("A real agency reads much more than it writes.", "Una agencia real lee mucho más de lo que escribe.")]),
            "rule": ("attack", "high", "yes", 5600, [
                ("It covers 97% of the excess with little collateral.", "Cubre el 97 % del exceso con poco daño colateral.")]),
        }),
    ),
    "headless": (
        brief(
            "unsure", "low",
            ("A headless browser on one network went from 4% to 29% of visits",
             "Un navegador sin ventana en una red pasa del 4 % al 29 % de las visitas"),
            ("Of 980 requests, 29% come from a headless browser, against 4% before. Its network rose from 21% to 44%, and "
             "it carries regular customers too.",
             "De 980 peticiones, el 29 % viene de un navegador sin ventana, frente al 4 % de antes. Su red ha subido del "
             "21 % al 44 %, y también lleva clientes habituales."),
            [(MODERATE, FOR, ("It asks for paths that do not exist.", "Pide rutas que no existen.")),
             (MODERATE, AGAINST, ("Only 7% of responses are 4xx.", "Solo el 7 % de las respuestas son 4xx.")),
             (MODERATE, AGAINST, ("The network already had 21% of the traffic.", "La red ya tenía el 21 % del tráfico."))],
            others=[("possible", ("A price comparison site.", "Un comparador de precios."),
                     ("Possible. They use browsers like this and visit many pages.",
                      "Posible. Usan navegadores así y visitan muchas páginas."))],
            why=("It is the narrowest combination found, and it covers 54% of the excess.",
                 "Es la combinación más estrecha que se ha encontrado y cubre el 54 % del exceso."),
            impact=("At most 0.766% of the traffic of the last 7 days would have matched: more than is usual for a rule.",
                    "Habría coincidido como máximo el 0,766 % del tráfico de los últimos 7 días: más de lo normal en una "
                    "regla."),
            checks=[("Ask the client which comparison sites they work with.",
                     "Pregunte al cliente con qué comparadores trabaja.")],
            ignored=("The visits go on. Nothing suggests harm so far.",
                     "Las visitas continúan. De momento nada indica que hagan daño."),
        ),
        panel("unsure", "low", {
            "traffic": ("unsure", "medium", "n/a", 6900, [
                ("It is automated, without a clear purpose.", "Es automático, sin un propósito claro.")]),
            "advocate": ("benign", "medium", "no", 4100, [
                ("It behaves like a comparison site.", "Se comporta como un comparador.")]),
            "rule": ("unsure", "medium", "no", 6000, [
                ("It leaves 46% of the excess out and touches real customers.",
                 "Deja fuera el 46 % del exceso y toca a clientes reales.")]),
        }, against=("The rule engineer: it leaves 46% of the excess out and touches real customers.",
                    "El ingeniero de reglas: deja fuera el 46 % del exceso y toca a clientes reales.")),
    ),
    "download": (
        brief(
            "attack", "medium",
            ("A download tool from one hosting network is copying the news site",
             "Una herramienta de descarga desde una red de alojamiento copia el sitio"),
            ("A download tool went from 0.1% to 36% of 2,650 requests. It asks for a different page almost every time and "
             "loads no images or styles.",
             "Una herramienta de descarga ha pasado del 0,1 % al 36 % de 2650 peticiones. Pide una página distinta casi "
             "cada vez y no carga imágenes ni estilos."),
            [(STRONG, FOR, ("The tool went from 0.1% to 36% of the traffic.",
                            "La herramienta ha pasado del 0,1 % al 36 % del tráfico.")),
             (MODERATE, AGAINST, ("Only 7% of responses are 4xx: it is reading public pages.",
                                  "Solo el 7 % de las respuestas son 4xx: lee páginas públicas."))],
            others=[("possible", ("A media monitoring service.", "Un servicio de seguimiento de medios."),
                     ("Possible. The client would know who it is.", "Posible. El cliente sabría quién es."))],
            why=("The network and the tool together cover 71% of the excess; either alone has honest users.",
                 "La red y la herramienta juntas cubren el 71 % del exceso; cada una por separado tiene usos legítimos."),
            impact=("At most 0.238% of the traffic of the last 7 days would have matched.",
                    "Habría coincidido como máximo el 0,238 % del tráfico de los últimos 7 días."),
            checks=[("Ask the client whether they pay for media monitoring.",
                     "Pregunte al cliente si tiene contratado un seguimiento de medios.")],
            ignored=("The whole site is copied.", "Copian el sitio entero."),
        ),
        panel("attack", "medium", {
            "traffic": ("attack", "medium", "n/a", 6200, [
                ("One tool walks the whole site.", "Una herramienta recorre todo el sitio.")]),
            "advocate": ("unsure", "medium", "yes", 3500, [
                ("It could be a service that the client pays for.", "Podría ser un servicio que paga el cliente.")]),
            "rule": ("attack", "medium", "yes", 5300, [("The rule is narrow enough.", "La regla es lo bastante estrecha.")]),
        }),
    ),
    "crawler": (
        brief(
            "unsure", "low",
            ("One network went from 3% to 82%, possibly a video crawler",
             "Una red pasa del 3 % al 82 %, quizá un rastreador de vídeo"),
            ("A network went from 2.8% to 82% of 4,200 requests, with the same tool as the uptime monitoring that is "
             "already registered as a known actor.",
             "Una red ha pasado del 2,8 % al 82 % de 4200 peticiones, con la misma herramienta que la supervisión de "
             "disponibilidad ya registrada como actor conocido."),
            [(MODERATE, FOR, ("62% of responses are 4xx.", "El 62 % de las respuestas son 4xx.")),
             (MODERATE, AGAINST, ("640 requests belong to a known actor.", "640 peticiones son de un actor conocido."))],
            no_rule=("No rule is proposed: any combination would also stop the uptime monitoring.",
                     "No se propone ninguna regla: cualquier combinación detendría también la supervisión."),
            checks=[("Ask the provider whether the monitoring has changed.",
                     "Pregunte al proveedor si ha cambiado la supervisión.")],
            ignored=("The errors continue and hide other failures.", "Los errores continúan y ocultan otros fallos."),
        ),
        None,
    ),
    "release": (
        brief(
            "unsure", "low",
            ("API traffic rose from 22% to 82%, but real visitors are mixed in",
             "El tráfico de la API sube del 22 % al 82 %, pero hay visitantes reales"),
            ("The API went from 22% to 82% of 4,200 requests while a deployment announced by the client is in progress.",
             "La API ha pasado del 22 % al 82 % de 4200 peticiones mientras hay un despliegue anunciado por el cliente."),
            [(STRONG, AGAINST, ("A new release was announced for these hours.",
                                "Se había anunciado una versión nueva para estas horas.")),
             (MODERATE, FOR, ("62% of responses are 4xx.", "El 62 % de las respuestas son 4xx."))],
            others=[("likely", ("The new release.", "La versión nueva."),
                     ("Likely. It calls the API more and still fails in places.",
                      "Probable. Llama más a la API y todavía falla en algunos puntos."))],
            no_rule=("No rule is proposed while a deployment is in progress.",
                     "No se propone ninguna regla mientras hay un despliegue en curso."),
            checks=[("Tell the client that the new version gives errors.",
                     "Avise al cliente de que la versión nueva da errores.")],
            ignored=("Nothing, if it is the release. Look again when it ends.",
                     "Nada, si es la versión nueva. Vuelva a mirarlo cuando termine."),
        ),
        None,
    ),
    "account": (
        brief(
            "unsure", "medium",
            ("One network went from 3% to 82%; it also carries regular users",
             "Una red pasa del 3 % al 82 %; también lleva usuarios habituales"),
            ("A broadband network went from 2.8% to 82% of 4,200 requests, with an ordinary browser and on the account "
             "pages. 62% of responses were 4xx errors.",
             "Una red de banda ancha ha pasado del 2,8 % al 82 % de 4200 peticiones, con un navegador corriente y en las "
             "páginas de la cuenta. El 62 % de las respuestas son errores 4xx."),
            [(STRONG, FOR, ("62% of responses are 4xx, on a path marked as sensitive.",
                            "El 62 % de las respuestas son 4xx, en una ruta marcada como sensible.")),
             (MODERATE, AGAINST, ("The browser is the one that most customers use.",
                                  "El navegador es el que usa la mayoría de los clientes."))],
            no_rule=("No rule is proposed: no combination covers the attack without touching legitimate traffic. Look for "
                     "the accounts involved instead.",
                     "No se propone ninguna regla: ninguna combinación cubre el ataque sin tocar tráfico legítimo. Busque "
                     "en su lugar las cuentas afectadas."),
            checks=[("Look in the SIEM for the accounts with more failures.",
                     "Busque en el SIEM las cuentas con más fallos.")],
            ignored=("The attempts on customer accounts go on.", "Continúan los intentos sobre cuentas de clientes."),
        ),
        None,
    ),
    "portal": (
        brief(
            "attack", "medium",
            ("A scripted client went from nothing to 81% of the patient portal",
             "Un cliente automatizado pasa de cero al 81 % del portal de pacientes"),
            ("aiohttp/ went from 0% to 81% and AS64501 from 1.2% to 83% of 3,100 requests. 62% of responses were 4xx errors.",
             "aiohttp/ ha pasado del 0 % al 81 % y AS64501 del 1,2 % al 83 % de 3100 peticiones. El 62 % de las respuestas "
             "son errores 4xx."),
            [(STRONG, FOR, ("62% of responses are 4xx, on a path marked as sensitive.",
                            "El 62 % de las respuestas son 4xx, en una ruta marcada como sensible.")),
             (WEAK, AGAINST, ("67 source IPs is few.", "67 IP de origen son pocas."))],
            why=("Network and tool together cover 99% of the excess.", "Red y herramienta juntas cubren el 99 % del exceso."),
            impact=("At most 0.03% of the traffic of the last 7 days would have matched.",
                    "Habría coincidido como máximo el 0,03 % del tráfico de los últimos 7 días."),
            checks=[("Look in the SIEM for successful logins from this network.",
                     "Busque en el SIEM accesos correctos desde esta red.")],
            ignored=("Nothing is stopped until somebody approves the rule.",
                     "No se detiene nada hasta que alguien apruebe la regla."),
            model=False,
        ),
        None,
    ),
    "app-release": (
        brief(
            "unsure", "low",
            ("One network went from 3% to 82%; the error rate is the usual one",
             "Una red pasa del 3 % al 82 %; los errores son los de siempre"),
            ("AS64503 went from 2.8% to 82% of 4,200 requests. 7% of responses were 4xx errors.",
             "AS64503 ha pasado del 2,8 % al 82 % de 4200 peticiones. El 7 % de las respuestas son errores 4xx."),
            [(MODERATE, AGAINST, ("Only 7% of responses are 4xx.", "Solo el 7 % de las respuestas son 4xx."))],
            no_rule=("No rule is proposed: the traffic has changed, but it does not behave like an attack.",
                     "No se propone ninguna regla: el tráfico ha cambiado, pero no se comporta como un ataque."),
            checks=[("Ask the client whether a new version of the app is out.",
                     "Pregunte al cliente si ha publicado una versión nueva de la aplicación.")],
            ignored=("Nothing, if it is the app.", "Nada, si es la aplicación."),
            model=False,
        ),
        None,
    ),
    "patients": (
        brief(
            "attack", "medium",
            ("A script went from 8% to 64% of requests and is failing logins",
             "Un script pasa del 8 % al 64 % de las peticiones y falla al entrar"),
            ("libwww-perl/ went from 8.4% to 64% of 4,200 requests. 62% of responses were 4xx errors.",
             "libwww-perl/ ha pasado del 8,4 % al 64 % de 4200 peticiones. El 62 % de las respuestas son errores 4xx."),
            [(STRONG, FOR, ("62% of responses are 4xx, on a path marked as sensitive.",
                            "El 62 % de las respuestas son 4xx, en una ruta marcada como sensible.")),
             (WEAK, AGAINST, ("26 source IPs is few.", "26 IP de origen son pocas."))],
            why=("The rule covers 91% of the excess.", "La regla cubre el 91 % del exceso."),
            impact=("At most 0.094% of the traffic of the last 7 days would have matched.",
                    "Habría coincidido como máximo el 0,094 % del tráfico de los últimos 7 días."),
            checks=[("Look in the SIEM for successful logins with this tool.",
                     "Busque en el SIEM accesos correctos con esta herramienta.")],
            ignored=("Nothing is stopped until somebody approves the rule.",
                     "No se detiene nada hasta que alguien apruebe la regla."),
            model=False,
        ),
        None,
    ),
}  # fmt: skip
