# Open Autonomous WAF

**El Autonomous WAF de código abierto para cualquier WAF y cualquier SIEM, con una persona al mando.**

[![ci](https://github.com/psiquis/open-autonomous-waf/actions/workflows/ci.yml/badge.svg)](https://github.com/psiquis/open-autonomous-waf/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue)](../LICENSE)

*Read this in English: [README.md](../README.md). El código, las órdenes y el resto de la documentación están en inglés desde la 0.5.0; el panel y la consola SOC se pueden usar en inglés o en español desde la 0.6.0.*

«Open» quiere decir cualquier WAF (Cloudflare, AWS WAF, Azure Front Door, Akamai, F5 XC), cualquier SIEM, tu propio modelo (local o por API), y tus datos se quedan contigo.

> **Qué es y qué no es.**
>
> - Un proyecto independiente de código abierto, sin afiliación con Cloudflare ni respaldo suyo. [Autonomous WAF](https://blog.cloudflare.com/autonomous-waf/) es el nombre de una función del WAF de Cloudflare que lo inspiró.
> - A pesar del nombre, no es un WAF ni actúa por su cuenta: lee logs y propone una regla, y una persona la aprueba. Solo puede crear él la regla en Cloudflare, y solo si se activa.

Open Autonomous WAF (OAW): propone reglas de WAF a partir de los logs que ya tienes en el SIEM. Detecta un cambio anómalo, construye una regla, la prueba contra tus últimos 7 días de tráfico y te la entrega escrita para tu WAF, con el motivo y las evidencias. **La decisión la toma siempre una persona.**

El proyecto se llamó primero Centinela, y ese sigue siendo el nombre del motor y del paquete de Python. La orden es `oaw`; `centinela` hace lo mismo y se mantiene, para que las instalaciones y los scripts que ya existen sigan funcionando. Las variables, los nombres de fichero, las cabeceras y los nombres de las reglas conservan también el prefijo `centinela`.

Es el código del artículo [Autonomous WAF en ciberseguridad.blog](https://ciberseguridad.blog/autonomous-waf-cloudflare-cualquier-waf/).

| Lee de | Escribe reglas para | Explica con | Avisa por |
| --- | --- | --- | --- |
| Analíticas de Cloudflare, Splunk, OpenSearch, Wazuh Indexer (con los logs de acceso completos, no las alertas), Elasticsearch, Cortex XSIAM, JSON por líneas | Cloudflare, AWS WAF, Azure Front Door, Akamai, F5 Distributed Cloud | Ollama, Claude o cualquier API compatible con OpenAI (opcional) | Teams, Slack, webhook firmado, consola |

> **Es un prototipo.** Nació para hacer las pruebas del artículo y sirve de base para construir algo más sólido. Úsalo en observación y no como única defensa.
>
> En real solo se han probado tres cosas: la lectura de las analíticas de Cloudflare de un sitio, la creación y retirada de una regla en él, y el modelo Qwen4 en local. El resto de WAF y de SIEM se prueban contra simuladores y esquemas, no contra los productos (la excepción es el conector de OpenSearch, que tiene una prueba contra un servidor real en la integración continua). La creación de reglas en Cloudflare solo se ha probado contra un simulador: de la API real solo se ha visto un rechazo (un token de solo lectura recibió 403 y la alerta quedó coherente). El modo SOC no se ha usado con clientes de verdad. El detalle está en [Qué está probado y qué no](#qué-está-probado-y-qué-no).

Tiene dos modos: **local**, para una persona en su equipo, y [**SOC**](#modo-soc), un servidor para varios clientes y varios analistas.

![Panel local en modo demo: la lista de alertas, con una abierta que muestra sus evidencias, dónde aplicar la regla y la decisión](panel.png)

Las capturas muestran datos simulados. Salvo la de la cola en español, están en inglés, el idioma por defecto.

## Probar la consola sin instalar nada

[`docs/demo/index.html`](demo/index.html) es la consola SOC en un solo fichero, con el servidor sustituido por código que se ejecuta en el navegador. Descárguelo (o clone el repositorio) y ábralo: GitHub enseña el código, no la página. Elija un rol y tendrá cuatro clientes inventados con WAF distintos, doce servicios y alertas en todos los estados. Las decisiones, las notas, las altas y el selector de idioma funcionan hasta que se recarga. No hace ninguna petición de red. Con `?lang=es` se abre en español.

Enseña cómo es la consola, no cómo detecta el motor: las alertas son datos de ejemplo y no hay nada conectado a ningún WAF ni SIEM. `python tools/build_static_demo.py` la genera de nuevo.

> Si vienes de la 0.7, ejecute `pip uninstall centinela-waf` **antes** de `pip install .`: la distribución se llama ahora `open-autonomous-waf` y las dos llevan el mismo paquete. No cambia nada de lo guardado.

> Si vienes de la 0.6.0, haz una copia y lee «Before upgrading» en el [CHANGELOG](../CHANGELOG.md): hay permisos que pasan al fichero del servidor, campos de despliegue obligatorios y un máximo nuevo de `max_events`.

> Si vienes de la 0.4.0, convierte tu configuración con `oaw migrate-config centinela.toml`; la base de datos se migra sola.

## Pruébalo en un minuto

Necesitas Python 3.11 o posterior. La demo no pide cuenta de Cloudflare, SIEM ni modelo.

```bash
git clone https://github.com/psiquis/open-autonomous-waf && cd open-autonomous-waf
python3 -m venv .venv && . .venv/bin/activate
pip install .
oaw panel --demo
```

Se abre un panel con una cuenta simulada y tres dominios, cada uno con un ataque distinto. Recorre el asistente, mira las alertas y aprueba una regla. Si tienes Ollama, elige tu modelo y las explicaciones serán suyas. En la consola, `oaw demo` hace lo mismo en texto.

## Con tu Cloudflare

```bash
oaw panel
```

El asistente te lleva por cuatro pasos:

1. **WAF y dominios.** Pega un token de API de Cloudflare y elige un dominio, varios o todos. Para leer bastan `Zone > Zone > Read` y `Zone > Analytics > Read`.
2. **Origen de los logs.** Splunk, OpenSearch o Wazuh, Cortex XSIAM, o las propias analíticas de Cloudflare si no tienes SIEM.
3. **Modelo.** Qwen en local con Ollama, Claude por API, o los dos: Qwen discute y Claude decide.
4. **Últimos ajustes.** Tus rutas sensibles y si quieres que la regla se cree en Cloudflare cuando la apruebes.

![Asistente: elección del WAF y de los dominios](wizard.png)

Después aprende de los últimos 7 días y empieza a vigilar. Deja la configuración en `centinela.toml` y las claves en `secrets.env`, legibles solo por tu usuario. El panel escucha solo en tu equipo. Si lo tienes en un servidor, abre un túnel con `ssh -L 8765:127.0.0.1:8765 servidor`.

**Cloudflare es el único WAF en el que puede crear reglas**, y solo si lo activas y apruebas cada una. Contra la API real de Cloudflare esa creación se ha probado una vez: una regla `managed_challenge` en una zona, retirada segundos después. Para AWS, Azure, Akamai y F5 escribe la regla y la aplicas tú.

El panel y la consola SOC están en inglés y en español: se elige en la cabecera o con `?lang=es`. La línea de órdenes y las explicaciones del modelo están en inglés; en un servidor, los avisos pueden ir en inglés o en español según el cliente.

### Qué modelo elegir

| Opción | A favor | En contra |
| --- | --- | --- |
| Qwen en local | No sale nada de tu red, sin coste por uso | Necesitas un equipo capaz |
| Claude por API | Mejor criterio esperable sin hardware propio. Por defecto, `claude-opus-5-6` | Coste por alerta y datos agregados fuera de tu red |
| Los dos | El debate va en local y solo la decisión usa la API | Sin medir, y dos piezas que mantener |

El modelo solo recibe números y etiquetas: nunca una IP, un User-Agent ni una ruta completa. El **debate**, un analista que acusa, otro que defiende y un juez que decide, es experimental y viene desactivado. Lo medimos con Qwen4 35B sobre los escenarios simulados:

| Situación | Opinión simple | Con debate |
| --- | --- | --- |
| Ataques (escáner y abuso de reset) | Todos reconocidos | Todos reconocidos |
| Campaña de marketing | Benigno siempre | Benigno siempre |
| Versión nueva de una app (6 casos) | «Duda» 6 de 6 | «Ataque» 6 de 6 |
| Tiempo por alerta | Unos 10 s | Unos 40 s |

Con el mismo modelo en los tres papeles, el defensor se rinde pronto y el juez lo toma como prueba. Claude no se ha medido todavía.

## Modo SOC

Para un equipo que vigila las webs de varios clientes. Es un servidor web con usuarios, roles, una cola de alertas común y un historial de quién hizo qué. Cada usuario solo ve sus clientes. El motor es el mismo del modo local.

### Probarlo en cinco minutos

```bash
pip install .
oaw server --demo
```

Abre `http://127.0.0.1:8765/`. La consola escribe tres usuarios con sus contraseñas: `admin` (administrador), `ana` (analista del cliente ACME) y `lucia` (solo lectura del cliente Globex). Los clientes, el tráfico y la cuenta de Cloudflare son simulados. La primera carga del histórico tarda unos segundos.

![Resumen de la consola: una fila por cliente con sus alertas pendientes, servicios y reglas puestas en un WAF](soc-overview.png)

El selector de cliente de la cabecera limita la cola, las métricas, la auditoría y las fichas, y queda en la dirección, así que la vista se puede recargar o compartir.

![Cola de alertas con alertas de cuatro clientes](soc-queue.png)

La misma cola en español:

![La cola de alertas con el selector en español](soc-queue-es.png)

### Ponerlo en marcha

1. Parte de [`examples/soc.toml`](../examples/soc.toml). Lo mínimo es `mode = "soc"` y `database`.
2. Da de alta el primer administrador. La contraseña se pide por teclado y tiene 12 caracteres como mínimo.

   ```bash
   oaw -c soc.toml users add admin --role admin
   oaw -c soc.toml server
   ```

3. Entra en `http://127.0.0.1:8765/`, abre **Clientes** y da de alta un cliente.
4. En su ficha, añade una **conexión**: de dónde salen los logs (tipo, dirección y secreto). Puedes probarla.
5. Añade un **servicio**: WAF, conexión, dominio y rutas sensibles. El servidor carga su histórico en segundo plano.
6. Crea los usuarios de los analistas en **Usuarios**.

![Detalle de una alerta: veredicto y decisión, evidencias y el bloque de dónde aplicar la regla](soc-alert.png)

<img src="soc-alert-mobile.png" alt="En el móvil: primero el veredicto y sus cifras, y los botones de decisión a mano abajo" width="320">

![Ficha de un cliente: datos, conexiones y servicios con su destino](soc-client.png)

El servidor escucha en claro. Para usarlo desde otros equipos hace falta TLS: un proxy inverso delante o `--cert` y `--key`. La [guía de operación](soc.md) explica el despliegue, las copias y qué hacer cuando algo falla.

### Roles

| Rol | Qué clientes ve | Qué puede hacer |
| --- | --- | --- |
| Administrador | Todos | Todo: clientes, conexiones, servicios, avisos, usuarios, auditoría de administración y decidir |
| Analista | Los que tenga asignados | Ver sus alertas y su estado, aprobar, cerrar, asignar, anotar, apuntar actores conocidos y anunciar despliegues |
| Solo lectura | Los que tenga asignados | Ver sus alertas, su estado y su historial |

Todos pueden cambiar su propia contraseña.

**Doble aprobación.** En los servicios que la piden, quien aprueba una alerta no puede ser quien crea la regla en el WAF: hacen falta dos personas con permiso para decidir. Viene activada cuando la acción la notan los visitantes (*managed challenge* o bloqueo). En un servidor solo se puede desactivar en el fichero de configuración (ver más abajo). El asistente del modo local la desactiva, porque allí las identidades no se comprueban.

En «Asignación» solo aparecen las personas con el cliente asignado. Un administrador ve todos los clientes, pero solo se le pueden asignar alertas de los que atiende.

### WAF: qué hace Open Autonomous WAF con cada uno

| WAF | Genera la regla para copiar o descargar | Puede crearla en el WAF | Acción propuesta |
| --- | --- | --- | --- |
| Cloudflare | Sí | Sí, si se activa | `log`. El asistente propone managed challenge si la zona no es Enterprise |
| AWS WAF | Sí | No | Count |
| Azure Front Door | Sí, sin condición de ruta | No | Log |
| Akamai | Sí, sin condición de ruta | No | Alert |
| F5 Distributed Cloud | Sí | No | `NEXT_POLICY`, con caducidad. `DENY` solo si se permite el bloqueo |

Crear la regla en Cloudflare está desactivado de fábrica, para el servidor y para cada servicio. Hacen falta las tres cosas, además de que una persona pulse el botón y lo confirme:

- `allow_apply = true` en `[cloudflare]`.
- `allow_apply = true` en el servicio.
- Un token con `Zone > Zone WAF > Edit`. En un servidor tiene que ser el de una conexión de Cloudflare de ese cliente, y el dominio debe verse con él.

La acción por defecto es `log`, que no afecta a nadie, pero Cloudflare solo la admite en zonas Enterprise. En las demás la regla se genera para copiar, y OAW solo la crea si el servicio elige `waf_options = { action = "managed_challenge" }` y además `allow_visitor_impact = true`. La acción `block` pide también `allow_block = true`.

Lo que relaja una salvaguarda no se toca desde la consola. En modo local esas claves van en el servicio, en `centinela.toml`. En un servidor van en el fichero de configuración del servidor y en ningún otro sitio:

```toml
[permissions."acme/shop"]          # o "acme/*"
allow_visitor_impact = true
allow_block = true
dual_approval = false
```

OAW retira la regla que ha creado cuando caduca (24 horas, ajustable con `expiry_hours`) o cuando se cierra la alerta. Para eso el servidor tiene que estar en marcha. Las reglas que copias a mano las tienes que retirar tú.

### Dónde aplicar cada regla

Cada servicio puede guardar dónde se aplican sus reglas (`target`). Toda propuesta lo lleva (consola, panel, `oaw show`, Teams, Slack, webhook e informe CSV), junto con el cliente, el dominio, la ruta en la consola del producto (orientativa: los menús cambian), la acción inicial y su efecto, y cuándo retirar la regla.

| WAF | Campos |
| --- | --- |
| Cloudflare | Nombre de la zona (`zone_name`) y, opcionalmente, la cuenta. El identificador es el `zone` del servicio y la fase es siempre `http_request_firewall_custom` |
| AWS WAF | Id de la cuenta, nombre de la web ACL, ámbito (`REGIONAL` o `CLOUDFRONT`), región y, opcionalmente, ARN |
| Azure Front Door | Suscripción, grupo de recursos y nombre de la política WAF |
| Akamai | Nombre o id de la configuración de seguridad, id de la política, id del contrato o clave de cambio de cuenta y, opcionalmente, versión de la configuración |
| F5 Distributed Cloud | Tenant, namespace y nombre del balanceador HTTP |

Salvo los marcados como opcionales, los campos tienen que estar rellenos para poder aprobar una regla de ese servicio (en un servidor). Se comprueba el formato, no que exista en el producto.

### Orígenes de los logs

| Origen | Qué se pide al dar de alta | Probado contra |
| --- | --- | --- |
| Analíticas de Cloudflare | Token de API. Solo sirve si el WAF es Cloudflare | Un dominio real, en modo local. Son datos muestreados |
| Splunk | Dirección, token y consulta | Un servidor que imita su API |
| Cortex XSIAM | Dirección, identificador y clave de API, consulta | Un servidor que imita su API |
| OpenSearch, Wazuh, Elasticsearch | Dirección, usuario y contraseña o clave, índice | OpenSearch real en la integración continua. Wazuh y Elasticsearch, no |

Los ficheros JSON por líneas solo se usan en el modo local.

## Cómo funciona

1. **Lee** la última ventana de 10 minutos. Si llega incompleta, no decide.
2. **Detecta** qué valores de JA4, ASN, User-Agent, método o ruta han crecido frente a la semana y frente a la misma hora del día y, con 14 días de histórico o más (`min_weekday_days`), al mismo día de la semana (h de Cohen).
3. **Comprueba el comportamiento.** Hacen falta dos señales, y al menos una hostil: muchos errores, sondeo de rutas inexistentes o insistencia sobre una ruta sensible.
4. **Construye** todas las combinaciones de una a cinco condiciones que tu WAF sabe expresar. Nunca usa la IP.
5. **Prueba** cada una contra el histórico. Sobreviven las que tocan como mucho el 0,1 % (límite superior de Wilson, en el histórico entero y en cada mitad por días alternos) y explican al menos la mitad del exceso total de la ventana. Si ninguna llega sola, propone hasta tres que lleguen juntas.
6. **Se calla** si no queda ninguna. Avisa del ataque, sin regla.
7. **Explica**, si has configurado un LLM. El modelo puede vetar la regla, pero no escribirla.

Además compara el **volumen** con la misma hora de otros días: peticiones o fallos de una ruta sensible, o el total. Si se ha multiplicado por `volume_factor` (3), sobran al menos `min_volume_excess` (300) peticiones y supera el percentil 95, avisa. Esa señal **nunca propone una regla**. Necesita al menos 12 ventanas de esa hora.

Lo que el WAF ya había frenado no cuenta. Los **actores conocidos** (una integración, un rastreador, el escáner contratado) se apartan del análisis y ninguna regla los toca. Se apuntan en el panel o en la configuración:

```toml
[[services.shop.known_actors]]
asn = 64600            # o ua = "...", o los dos
note = "integración de facturación"
expires = 2027-06-30    # opcional en el fichero; obligatorio desde la consola, como mucho a 180 días
```

Un actor conocido es una puerta abierta: quien salga de esa red o lleve ese texto no alerta. Ponle caducidad y sé concreto.

La detección es estadística y da siempre el mismo resultado con los mismos datos.

### Qué supone el límite del 0,1 %

El límite de Wilson es una estimación optimista, no una garantía:

- Supone que cada petición es independiente de las demás. No lo son: llegan por sesiones, clientes y horas.
- Con datos muestreados (las analíticas de Cloudflare) las cuentas son ya estimaciones.
- La regla se elige entre miles de combinaciones con el mismo histórico, sin corregir por comparaciones múltiples.
- Mirar cada mitad del histórico descarta reglas que solo parecen inocuas en el conjunto. No es una validación fuera de muestra: las dos mitades intervienen en la elección.

## Sin panel, con ficheros

Para un servidor, un contenedor o varios servicios a la vez.

**1. Configura.** Parte de [`examples/centinela.toml`](../examples/centinela.toml) (Splunk), [`opensearch.toml`](../examples/opensearch.toml) o [`xsiam.toml`](../examples/xsiam.toml). Lo más importante son `paths` y `sensitive_paths`: sin ellas no puede distinguir un abuso de tu página de login. `oaw paths --service shop` te sugiere prefijos.

**2. Comprueba** la conexión, los campos y el LLM:

```bash
export SPLUNK_TOKEN=... TEAMS_WEBHOOK=...
oaw -c centinela.toml check
```

**3. Carga el histórico.** Si te saltas este paso no opinará hasta que acumule seis días:

```bash
oaw -c centinela.toml backfill
```

**4. Ejecuta:**

```bash
oaw -c centinela.toml run --loop       # o sin --loop, desde cron
```

Con Docker: `cp .env.example .env`, deja tu `centinela.toml` en la carpeta y `docker compose up -d`. El histórico se carga con `docker compose run --rm centinela backfill`. Para systemd tienes la [unidad](../examples/systemd/centinela.service). `oaw health` termina con error si algún servicio se atrasa.

### El día a día

```bash
oaw proposals --status pending
oaw show 08793283                                  # motivo, evidencias y regla
oaw show 08793283 --rule-only > regla.json
oaw approve 08793283 --person ana --reason "escáner confirmado"
oaw legitimate 08793283 --person ana --reason "es nuestro proveedor"
oaw handled-elsewhere 08793283 --person ana --reason "bloqueada la IP en el balanceador"
oaw mark-applied 08793283 --person ana --reason "regla puesta en Akamai" --ticket CHG-1042
oaw deployment --service shop --hours 4 --person ana --reason "app 9.0"
oaw report                                         # acierto según las revisiones
```

- **Aprobar** no toca el WAF. Deja constancia, fija una caducidad de 24 horas y avisa cuando vence. Con `--apply`, y solo si has puesto `allow_apply = true` en `[cloudflare]` y en el servicio, crea además la regla en Cloudflare y la retira al caducar.
- **Legítimo** (y `reject`) devuelve ese tráfico a la línea base. **Confirmada fuera** la cierra como ataque resuelto sin la regla, y no vuelve a la línea base.
- **Marcar como aplicada** o **retirada** deja constancia de lo que has hecho a mano en un WAF en el que Open Autonomous WAF no escribe.
- **Despliegue** es para los días de versión nueva. Una huella recién nacida tiene impacto cero en el histórico y aun así puede ser tu app.

### Antes de aplicar una regla

| WAF | Acción propuesta | Ten en cuenta |
| --- | --- | --- |
| Cloudflare | `log` | `log` es solo para Enterprise: sin ese plan elige `managed_challenge`. JA4 necesita Bot Management en Enterprise. |
| AWS WAF | Count | El log de AWS WAF no trae la respuesta del origen. Usa los accesos de CloudFront o del balanceador. |
| Azure Front Door | Log | No usa la ruta. ASN pide la API 2026-04-01 y JA4 puede necesitar que Microsoft lo habilite. |
| Akamai | Alert | No usa la ruta. El ASN va en una client list que creas tú. |
| F5 Distributed Cloud | `NEXT_POLICY`, con caducidad | No bloquea, pero el tráfico que coincide se salta el resto de esa política. No se ha probado contra F5: pruébala antes en preproducción. |

Si no tienes una de las piezas, quítala con `conditions = ["asn", "ua", "method", "path"]`. El motor buscará la regla sin ella, en lugar de recortar una ya probada.

## Qué está probado y qué no

`oaw evaluate` mide el motor con tráfico simulado. Estos son los resultados, con 60 repeticiones por escenario. Salen iguales con las condiciones de Cloudflare y con las de Akamai:

| Escenario | Decisión |
| --- | --- |
| Escáner, agente que rota IP, abuso de reset, robo de documentos | Alerta con regla, 60 de 60 en cada uno |
| Atacante que copia huella, red y navegador de tus clientes | Alerta sin regla, 60 de 60 |
| Tráfico normal, campaña de marketing, versión nueva de la app | Ninguna regla propuesta en 180 ventanas. La campaña, que triplica el tráfico, levanta una alerta de volumen en 30 de sus 60 |

La tabla hay que leerla sabiendo lo fácil que es el simulador: su tráfico legítimo tiene 4 huellas JA4 y 5 redes, y cada uno de esos cuatro ataques trae una huella o una red que los visitantes no tienen, con entre el 20 y el 50 % de las peticiones de la ventana.

Las reglas cubrieron todo el tráfico hostil simulado y no tocaron tráfico legítimo en la ventana siguiente. **Son ataques limpios en un simulador hecho por quien escribió el motor. Con tráfico real los números serán peores.**

`oaw evaluate` incluye además casos difíciles, y varios salen mal. Están en [Lo que no detecta](soc.md#what-it-does-not-detect).

### Una semana real

Entre el 22 y el 29 de diciembre de 2026 pasamos por el motor el tráfico de ciberseguridad.blog leído de las analíticas de Cloudflare: unas 298.000 peticiones en 1.008 ventanas, cada una contra sus 7 días anteriores, con Qwen4 35B y sin JA4. La clasificación se hizo después, mirando las rutas pedidas.

| Qué había detrás | Primera pasada | Tras corregir el 429 |
| --- | --- | --- |
| Búsqueda de secretos y paneles (`.env`, copias, `.php`) | 24 | 26 |
| Exploración del gestor de contenidos | 8 | 13 |
| Rastreadores que leían artículos deprisa | 18 | 0 |
| Otros, casi todos con veredicto «duda» | 16 | 16 |
| **Alertas en total** | **66** | **55** |

- **El fallo que descubrió.** El motor contaba como error del atacante el 429 con el que Cloudflare frenaba a los rastreadores. Está corregido, y la mejora se midió sobre los mismos datos, así que no vale como prueba independiente.
- **Solo 5 alertas llevaron regla.** Sin JA4 cuesta separar a un escáner del resto de su red. En 42 de 55, casi todo venía de una sola IP, y ahí encaja mejor un límite de peticiones. Open Autonomous WAF ahora lo dice.
- **Las reglas llegaban tarde.** En las 24 horas siguientes a cada propuesta, las cinco juntas habrían tocado una petición. Un escaneo corto acaba antes de que nadie apruebe nada. La utilidad está en campañas largas.

- **Probado de forma automática:** el conector de OpenSearch contra un servidor real, la regla de AWS contra el esquema de botocore, los nombres de Azure contra su SDK, y que las reglas de Cloudflare y AWS seleccionan las mismas peticiones que se probaron.
- **Probado a mano:** la lectura desde Cloudflare con un dominio real, y las instrucciones y el formato que recibe el LLM, con Qwen4 35B en Ollama. Reconoció 15 de 15 ataques simulados, a unos 9 segundos por alerta en un PC doméstico. No se han medido Claude ni las API compatibles con OpenAI.
- **La consola:** `tests/soc_walkthrough.py` recorre en Chromium el servidor SOC, el panel local (ambos en modo demo) y la demo estática, en los dos idiomas, a 1440 y 390 px. Se ejecuta a mano, no en la integración continua.
- **Apenas probado contra el producto real:** crear y retirar reglas en Cloudflare. Se ha hecho una vez, en una zona: una regla `managed_challenge`, añadida detrás de las dos reglas personalizadas que había y retirada segundos después al cerrar la alerta. No se ha visto en real: la regla actuando sobre tráfico, la retirada por caducidad ni la acción `log` de los planes Enterprise.
- **Sin probar contra el producto real:** los conectores de Splunk y XSIAM (se prueban contra un servidor que imita su API), los avisos de Teams y Slack, y la aplicación de las reglas en cualquiera de los cinco WAF. Las rutas de consola de cada producto se han escrito de conocimiento y no se han comprobado en ellas.
- **Sin probar:** otros navegadores distintos de Chromium, lectores de pantalla, móviles físicos y la consola con cientos de clientes o miles de alertas.

Empieza con un mes en silencio, sin aplicar nada, y mira `oaw report`.

## Límites conocidos

- **Ataques lentos.** Por debajo del 3 o 4 % del tráfico de la ventana no los ve. Puedes definir el mismo servicio dos veces, con `window_minutes = 10` y con `360`.
- **Línea base envenenada.** Quien meta tráfico con su propia huella durante la semana anterior empeora la regla o la hace inviable.
- **Datos muestreados.** Las analíticas de Cloudflare son estimaciones: sirven para probar, no para decidir en serio. Usa el log completo.
- **Ataques que parecen visitantes.** Ver [Lo que no detecta](soc.md#what-it-does-not-detect).
- **Tamaño.** Cada ventana se carga en memoria: 500.000 registros por defecto (`max_events`) y 1.000.000 como mucho. Agrupa en la consulta, como en el ejemplo de Splunk.
- **Ataques sin regla.** Su tráfico pasa a la línea base, así que un escáner que vuelve cada día cuesta más de aislar.
- **La hora y el día de la semana son UTC.** «La misma hora» y «el mismo día de la semana» se calculan en UTC. Tras un cambio de horario de verano, un sitio que sigue la hora local se compara con la hora vecina hasta que el histórico se pone al día.
- **Rutas codificadas.** Se compara la ruta tal como está en el log. Si tu WAF la normaliza antes de evaluar, el resultado puede diferir.

## Laboratorio del artículo

En [`laboratorio/`](../laboratorio) están el prototipo original y los resultados que cita el artículo, para poder reproducirlos. No lo uses en producción.

## Seguridad y colaboración

Lee [SECURITY.md](../SECURITY.md) y [CONTRIBUTING.md](../CONTRIBUTING.md). Licencia [Apache 2.0](../LICENSE).
