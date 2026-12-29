# Centinela

Propone reglas de WAF a partir de los logs que ya tienes en el SIEM. Detecta un cambio anómalo, construye una regla, la prueba contra tus últimos 7 días de tráfico y te la entrega escrita para tu WAF, con el motivo y las evidencias. **La decisión la toma siempre una persona.**

*Centinela reads WAF logs from your SIEM, detects anomalous traffic, builds a candidate rule, replays it against the last 7 days and hands it to an analyst in the syntax of your WAF. Nothing reaches the WAF without a human approval.*

Es el código del artículo [Autonomous WAF en ciberseguridad.blog](https://ciberseguridad.blog/autonomous-waf-cloudflare-cualquier-waf/).

| Lee de | Escribe reglas para | Explica con | Avisa por |
| --- | --- | --- | --- |
| Analíticas de Cloudflare, Splunk, OpenSearch, Wazuh, Elasticsearch, Cortex XSIAM, JSON por líneas | Cloudflare, AWS WAF, Azure Front Door, Akamai, F5 Distributed Cloud | Ollama, Claude o cualquier API compatible con OpenAI (opcional) | Teams, Slack, webhook firmado, consola |

> **Es un prototipo.** Nació para hacer las pruebas del artículo y sirve de base para construir algo más sólido. Úsalo en observación y no como única defensa.

![Panel de Centinela con una alerta real de ciberseguridad.blog, la explicación de Qwen y la regla propuesta](docs/panel.png)

## Pruébalo en un minuto

Necesitas Python 3.11 o posterior. La demo no pide cuenta de Cloudflare, SIEM ni modelo.

```bash
git clone https://github.com/psiquis/centinela-waf && cd centinela-waf
python3 -m venv .venv && . .venv/bin/activate
pip install .
centinela panel --demo
```

Se abre un panel con una cuenta simulada y tres dominios, cada uno con un ataque distinto. Recorre el asistente, mira las alertas y aprueba una regla. Si tienes Ollama, elige tu modelo y las explicaciones serán suyas. En la consola, `centinela demo` hace lo mismo en texto.

## Con tu Cloudflare

```bash
centinela panel
```

El asistente te lleva por cuatro pasos:

1. **WAF y dominios.** Pega un token de API de Cloudflare y elige un dominio, varios o todos. Para leer bastan `Zone > Zone > Read` y `Zone > Analytics > Read`.
2. **Origen de los logs.** Splunk, OpenSearch o Wazuh, Cortex XSIAM, o las propias analíticas de Cloudflare si no tienes SIEM.
3. **Modelo.** Qwen en local con Ollama, Claude por API, o los dos: Qwen discute y Claude decide.
4. **Últimos ajustes.** Tus rutas sensibles y si quieres que la regla se cree en Cloudflare cuando la apruebes.

![Asistente: elección del WAF y de los dominios](docs/asistente.png)

Después aprende de los últimos 7 días y empieza a vigilar. Deja la configuración en `centinela.toml` y las claves en `secretos.env`, legibles solo por tu usuario. El panel escucha solo en tu equipo. Si lo tienes en un servidor, abre un túnel con `ssh -L 8765:127.0.0.1:8765 servidor`.

**Cloudflare es el único WAF al que se conecta.** Para AWS, Azure, Akamai y F5 escribe la regla y la aplicas tú.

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

## Cómo funciona

1. **Lee** la última ventana de 10 minutos. Si llega incompleta, no decide.
2. **Detecta** qué valores de JA4, ASN, User-Agent, método o ruta han crecido frente a la semana y frente a la misma hora del día (h de Cohen).
3. **Comprueba el comportamiento.** Hacen falta dos señales, y al menos una hostil: muchos errores, sondeo de rutas inexistentes o insistencia sobre una ruta sensible.
4. **Construye** todas las combinaciones de una a cinco condiciones que tu WAF sabe expresar. Nunca usa la IP.
5. **Prueba** cada una contra el histórico. Sobreviven las que tocan como mucho el 0,1 % (límite superior de Wilson) y explican al menos la mitad del exceso.
6. **Se calla** si no queda ninguna. Avisa del ataque, sin regla.
7. **Explica**, si has configurado un LLM. El modelo puede vetar la regla, pero no escribirla.

La detección es estadística y da siempre el mismo resultado con los mismos datos.

## Sin panel, con ficheros

Para un servidor, un contenedor o varios servicios a la vez.

**1. Configura.** Parte de [`ejemplos/centinela.toml`](ejemplos/centinela.toml) (Splunk), [`opensearch.toml`](ejemplos/opensearch.toml) o [`xsiam.toml`](ejemplos/xsiam.toml). Lo más importante son `rutas` y `rutas_sensibles`: sin ellas no puede distinguir un abuso de tu página de login. `centinela rutas --servicio tienda` te sugiere prefijos.

**2. Comprueba** la conexión, los campos y el LLM:

```bash
export SPLUNK_TOKEN=... TEAMS_WEBHOOK=...
centinela -c centinela.toml comprobar
```

**3. Carga el histórico.** Si te saltas este paso no opinará hasta que acumule seis días:

```bash
centinela -c centinela.toml cargar
```

**4. Ejecuta:**

```bash
centinela -c centinela.toml ejecutar --bucle      # o sin --bucle, desde cron
```

Con Docker: `cp .env.example .env`, deja tu `centinela.toml` en la carpeta y `docker compose up -d`. El histórico se carga con `docker compose run --rm centinela cargar`. Para systemd tienes la [unidad](ejemplos/systemd/centinela.service). `centinela salud` termina con error si algún servicio se atrasa.

### El día a día

```bash
centinela propuestas --estado pendiente
centinela ver 08793283                                   # motivo, evidencias y regla
centinela ver 08793283 --solo-regla > regla.json
centinela aprobar 08793283 --persona ana --motivo "escáner confirmado"
centinela rechazar 08793283 --persona ana --motivo "es nuestro proveedor"
centinela despliegue --servicio tienda --horas 4 --persona ana --motivo "app 9.0"
centinela informe                                        # acierto según las revisiones
```

- **Aprobar** no toca el WAF. Deja constancia, fija una caducidad de 24 horas y avisa cuando vence. Con `--aplicar`, y solo si has puesto `permitir_aplicar = true`, crea además la regla en Cloudflare y la retira al caducar.
- **Rechazar** devuelve ese tráfico a la línea base como legítimo.
- **Despliegue** es para los días de versión nueva. Una huella recién nacida tiene impacto cero en el histórico y aun así puede ser tu app.

### Antes de aplicar una regla

| WAF | Acción propuesta | Ten en cuenta |
| --- | --- | --- |
| Cloudflare | Managed challenge | JA4 necesita Bot Management en Enterprise. `log` es solo para Enterprise. |
| AWS WAF | Count | El log de AWS WAF no trae la respuesta del origen. Usa los accesos de CloudFront o del balanceador. |
| Azure Front Door | Log | No usa la ruta. ASN pide la API 2026-04-01 y JA4 puede necesitar que Microsoft lo habilite. |
| Akamai | Alert | No usa la ruta. El ASN va en una client list que creas tú. |
| F5 Distributed Cloud | Deny, con caducidad | La documentación no describe un modo de observación por regla. Pruébala antes en preproducción. |

Si no tienes una de las piezas, quítala con `condiciones = ["asn", "ua", "metodo", "ruta"]`. El motor buscará la regla sin ella, en lugar de recortar una ya probada.

## Qué está probado y qué no

`centinela evaluar` mide el motor con tráfico simulado. Estos son los resultados, con 60 repeticiones por escenario. Salen iguales con las condiciones de Cloudflare y con las de Akamai:

| Escenario | Decisión |
| --- | --- |
| Escáner, agente que rota IP, abuso de reset, robo de documentos | Alerta con regla, 60 de 60 en cada uno |
| Atacante que copia huella, red y navegador de tus clientes | Alerta sin regla, 60 de 60 |
| Tráfico normal, campaña de marketing, versión nueva de la app | Ninguna regla propuesta en 180 ventanas |

Las reglas cubrieron todo el tráfico hostil simulado y no tocaron tráfico legítimo en la ventana siguiente. **Son ataques limpios en un simulador hecho por quien escribió el motor. Con tráfico real los números serán peores.**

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
- **Solo 5 alertas llevaron regla.** Sin JA4 cuesta separar a un escáner del resto de su red. En 42 de 55, casi todo venía de una sola IP, y ahí encaja mejor un límite de peticiones. Centinela ahora lo dice.
- **Las reglas llegaban tarde.** En las 24 horas siguientes a cada propuesta, las cinco juntas habrían tocado una petición. Un escaneo corto acaba antes de que nadie apruebe nada. La utilidad está en campañas largas.

- **Probado de forma automática:** el conector de OpenSearch contra un servidor real, la regla de AWS contra el esquema de botocore, los nombres de Azure contra su SDK, y que las reglas de Cloudflare y AWS seleccionan las mismas peticiones que se probaron.
- **Probado a mano:** la lectura desde Cloudflare con un dominio real, y las instrucciones y el formato que recibe el LLM, con Qwen4 35B en Ollama. Reconoció 15 de 15 ataques simulados, a unos 9 segundos por alerta en un PC doméstico. No se han medido Claude ni las API compatibles con OpenAI.
- **Sin probar contra el producto real:** crear reglas en Cloudflare (se ejercita contra una cuenta simulada con las mismas rutas de API), los conectores de Splunk y XSIAM (se prueban contra un servidor que imita su API), los avisos de Teams y Slack, y la aplicación de las reglas en cualquiera de los cinco WAF.

Empieza con un mes en silencio, sin aplicar nada, y mira `centinela informe`.

## Límites conocidos

- **Ataques lentos.** Por debajo del 3 o 4 % del tráfico de la ventana no los ve. Puedes definir el mismo servicio dos veces, con `ventana_minutos = 10` y con `360`.
- **Línea base envenenada.** Quien meta tráfico con su propia huella durante la semana anterior empeora la regla o la hace inviable.
- **Datos muestreados.** Las analíticas de Cloudflare son estimaciones: sirven para probar, no para decidir en serio. Usa el log completo.
- **Volumen.** Cada ventana se carga en memoria, con un máximo de 500.000 registros. Agrupa en la consulta, como en el ejemplo de Splunk.
- **Ataques sin regla.** Su tráfico pasa a la línea base, así que un escáner que vuelve cada día cuesta más de aislar.
- **Rutas codificadas.** Se compara la ruta tal como está en el log. Si tu WAF la normaliza antes de evaluar, el resultado puede diferir.

## Laboratorio del artículo

En [`laboratorio/`](laboratorio) están el prototipo original y los resultados que cita el artículo, para poder reproducirlos. No lo uses en producción.

## Seguridad y colaboración

Lee [SECURITY.md](SECURITY.md) y [CONTRIBUTING.md](CONTRIBUTING.md). Licencia [Apache 2.0](LICENSE).
