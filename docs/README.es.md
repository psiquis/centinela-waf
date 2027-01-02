<p align="center"><img src="img/banner.png" alt="Open Autonomous WAF: reglas de WAF a partir de tus propios logs" width="100%"></p>

# Open Autonomous WAF

**Propuestas de reglas para el WAF que ya tienes, a partir de los logs que ya tienes. Decide una persona.**

**[Demo en vivo](https://psiquis.github.io/open-autonomous-waf/demo/?lang=es)** · [Inicio rápido](#inicio-rápido) · [Una detección real](#una-detección-real) · [WAF compatibles](#waf-compatibles) · [Documentación](#documentación) · [Hoja de ruta](../ROADMAP.md) · [English](../README.md)

Open Autonomous WAF (OAW) lee los logs web que ya tienes, detecta un cambio anómalo, construye una regla, la prueba contra tus últimos 7 días de tráfico y te la entrega escrita para tu WAF, con el motivo y las evidencias. **La decisión la toma siempre una persona.**

[![La regla que propuso OAW durante una prueba real, con su motivo y su alcance](img/oaw-regla-es.png)](https://psiquis.github.io/open-autonomous-waf/demo/?lang=es)

*Una regla que OAW propuso mientras una herramienta de pentesting con IA atacaba nuestro propio sitio. La rechazamos, y [el motivo](#una-detección-real) explica por qué decide una persona. Pulsa la imagen para abrir la demo en vivo.*

- **10 WAF.** Uno verificado contra el producto real (Cloudflare) y nueve escritos a partir de la documentación de cada fabricante.
- **Tus logs.** Splunk, OpenSearch, Cortex XSIAM o la API de logs de Cloudflare, AWS, Azure y F5 Distributed Cloud.
- **Tu modelo, o ninguno.** En local con Ollama, o Anthropic, OpenAI, xAI, DeepSeek, OpenRouter y las API compatibles. Solo recibe cifras y etiquetas, y nunca escribe ni aprueba una regla.
- **Una consola SOC para varios clientes**, en español y en inglés, con roles y [perfiles de acceso](soc.md#access-profiles), doble aprobación, segundo factor opcional y registro de auditoría.
- **Hecho para integrarse.** Un webhook firmado con un contrato versionado para tu SOAR o n8n, y una API HTTP con tokens.

> **Estado: 0.13, temprano.** Solo Cloudflare se ha probado contra el producto real (lecturas de analíticas y una regla creada y retirada). Todo lo demás está construido sobre documentación de los fabricantes y tests. Úsalo en observación y nunca como única defensa.
>
> No es un WAF: se pone al lado del tuyo y propone. Es un proyecto independiente, sin relación con Cloudflare, cuyo [Autonomous WAF](https://blog.cloudflare.com/autonomous-waf/) lo inspiró.

## Inicio rápido

**En el navegador, sin instalar nada:** abre la [demo en vivo](https://psiquis.github.io/open-autonomous-waf/demo/?lang=es). Es la consola SOC con clientes y alertas simulados, en una sola página que no hace peticiones de red. Enseña cómo se comporta la consola, no cómo detecta el motor. También puedes descargar [esa página](demo/index.html) y abrirla sin conexión.

**En tu equipo, con el motor en marcha:** necesitas Python 3.11 o posterior en Linux. En Windows usa WSL o Docker: el comando no arranca de forma nativa. En macOS no se ha probado. La demo no pide cuenta de Cloudflare, SIEM ni modelo.

```bash
git clone https://github.com/psiquis/open-autonomous-waf && cd open-autonomous-waf
python3 -m venv .venv && . .venv/bin/activate
pip install .
oaw server --demo
```

Abre `http://127.0.0.1:8765/?lang=es`. El terminal escribe tres usuarios de demostración con sus contraseñas. Verás la consola SOC con clientes, tráfico y alertas simulados: abre una, lee las evidencias y la regla, y apruébala o ciérrala.

## Una detección real

El 31 de diciembre de 2026 lanzamos una herramienta de pentesting con IA contra [ciberseguridad.blog](https://ciberseguridad.blog/autonomous-waf-cloudflare-cualquier-waf/), nuestro propio sitio. A los diez minutos del pico de tráfico, OAW levantó una alerta de severidad alta y propuso una regla.

![Resumen con una alerta pendiente](img/oaw-resumen-es.png)

![La alerta, sus evidencias y la regla propuesta](img/oaw-alerta-es.png)

- **Qué hizo el analista.** No aprobó la regla, porque coincidía con una red compartida que también usan visitantes legítimos. Por eso decide una persona.
- **Qué dijo el panel de revisión.** Durante la prueba en directo no respondió, porque la clave de OpenRouter que se había introducido era una clave de gestión y no una clave de API. Es lo que se ve en las capturas. Ese mismo día se volvió a ejecutar sobre la misma alerta guardada, ya con una clave válida: 3 de 3 revisores dijeron "ataque", con confianza media, en unos 20 segundos, y dos de ellos señalaron por su cuenta que la red de origen (AS13335) es compartida y que podía tratarse de una herramienta propia.

Es un caso, no una medición. El relato completo está en [docs/real-detection.md](real-detection.md) (en inglés).

| Cola | Cifras y comprobaciones | Modelos |
| --- | --- | --- |
| ![Cola de alertas](img/oaw-cola-es.png) | ![Regla, comprobaciones antes de aprobar y cifras](img/oaw-cifras-es.png) | ![Agentes y conexiones](img/oaw-modelos-es.png) |

## WAF compatibles

| WAF | Qué puede expresar la regla | Lee sus logs por su propia API | Probado contra el producto real |
| --- | --- | --- | --- |
| [Cloudflare](waf/cloudflare.md) | Completa. OAW también puede crearla, si lo activas | Sí (muestreado) | Sí, lecturas y una escritura de prueba |
| [AWS WAF](waf/aws.md) | Completa | Experimental | No |
| [F5 Distributed Cloud](waf/f5_xc.md) | Completa | Experimental (muestreado) | No |
| [Google Cloud Armor](waf/gcp_armor.md) | Completa en políticas de backend globales | Previsto | No |
| [Azure Front Door](waf/azure_fd.md) | Parcial, sin ruta | Experimental | No |
| [Akamai](waf/akamai.md) | Parcial, sin ruta ni JA4 | No | No |
| [Imperva](waf/imperva.md) | Parcial, solo red y método | No | No |
| [Fastly](waf/fastly.md) | Casi solo alerta | No | No |
| [Azure Application Gateway](waf/azure_appgw.md) | Casi solo alerta | Experimental | No |
| [F5 BIG-IP](waf/f5_bigip.md) | Casi solo alerta | No | No |

La forma de las reglas de seis de estos productos además se ha [comparado con las definiciones que publican sus fabricantes](verify-a-waf.md#what-was-already-checked-without-the-product) (página en inglés), lo que no equivale a probarlas.

Un SIEM (Splunk, OpenSearch, Wazuh, Elasticsearch, Cortex XSIAM) sirve como origen de logs para cualquier WAF. "Casi solo alerta" quiere decir que la regla que OAW escribe para ese producto no puede usar la red ni el JA4, así que pocas reglas superan la prueba contra tu histórico.

**¿Tienes alguno de estos? [Cuéntanos si acepta la regla](https://github.com/psiquis/open-autonomous-waf/issues/new?template=waf_verification.yml).** Es la aportación más útil ahora mismo. Para F5 Distributed Cloud, Akamai, Imperva y Azure Front Door hay [pasos de diez minutos que no tocan el tráfico](verify-a-waf.md) (en inglés).

## Cómo funciona

```mermaid
flowchart LR
    logs["Tus logs<br/>SIEM o API del WAF"] --> engine["Motor<br/>detecta, construye, prueba"]
    engine --> store[("Alertas e histórico")]
    store --> review["Panel de revisión<br/>modelos opcionales"]
    review --> store
    store --> console["Consola y<br/>avisos"]
    console --> person(["Decide una persona"])
    person --> waf["Tu WAF"]
```

1. **Lee** la última ventana de 10 minutos de tráfico.
2. **Detecta** qué huellas (JA4), redes, User-Agent, métodos o rutas han crecido frente a la semana anterior.
3. **Comprueba el comportamiento**: hacen falta dos señales y al menos una hostil (errores, sondeo, insistencia sobre una ruta sensible).
4. **Construye** todas las combinaciones de condiciones que tu WAF sabe expresar. Nunca usa la dirección IP.
5. **Prueba** cada una contra tu histórico. Una regla sobrevive si habría tocado como mucho el 0,1 % del tráfico pasado y explica al menos la mitad del exceso.
6. **No propone regla** si ninguna sobrevive: recibes la alerta sin ella.
7. **Explica** y, si quieres, pide una segunda opinión a un máximo de tres modelos. Pueden frenar una regla, nunca aprobarla.

El detalle está en [How it decides](how-it-works.md) y el esquema de las piezas en [Architecture](architecture.md).

## En qué se diferencia

| | Qué hace | Qué cambia en OAW |
| --- | --- | --- |
| CrowdSec | Detecta malos comportamientos en los logs y en las peticiones HTTP, comparte una lista de direcciones y bloquea con sus propios componentes | OAW nunca escribe una regla sobre una dirección IP y no bloquea nada por su cuenta. Escribe una regla para el WAF que ya tienes y la aprueba una persona |
| Coraza o ModSecurity con el Core Rule Set | Inspecciona cada petición, en el camino del tráfico, con un conjunto general de reglas | OAW no está en el camino. Lee los logs después y propone una sola regla, estrecha, para lo que ha cambiado en tu tráfico |
| Las funciones automáticas de tu WAF | Trabajan dentro de un producto | OAW trabaja desde fuera, escribe para diez productos (uno verificado por ahora) y enseña las evidencias y el tráfico que la regla habría tocado |

Resuelven problemas distintos y pueden convivir.

## Lo que no hace

- No bloquea nada por su cuenta y no hay ningún ajuste para que lo haga.
- No ve los ataques lentos (por debajo del 3 o 4 % del tráfico de una ventana) ni a los atacantes que se parecen a tus visitantes.
- No tiene un banco de pruebas con tráfico etiquetado: se ha medido con escenarios simulados y con una semana real de un solo sitio.
- Todavía no tiene inicio de sesión único ni alta disponibilidad. El segundo factor es opcional y no se puede imponer.

Lee [What is tested and known limits](testing-and-limits.md) antes de fiarte de una alerta. Empieza con un mes en silencio, sin aplicar nada.

## Documentación

La documentación está en inglés. El [glosario](GLOSSARY.md) da el término español de cada palabra.

| Para | Lee |
| --- | --- |
| Probarlo en un equipo, con asistente o con un fichero | [Local mode](local-mode.md) |
| Usarlo en un equipo de personas con varios clientes | [SOC server: operations guide](soc.md), con ejemplos de [Caddy](../examples/Caddyfile) y [nginx](../examples/nginx/oaw.conf) |
| Configurar los WAF, la creación de reglas y los orígenes de logs | [Configuration](configuration.md), [log sources](log-sources.md), [una página por WAF](waf/) |
| Elegir y configurar los modelos | [Models and the review panel](models.md) |
| Conectar un SOAR, n8n o un script | [Webhook contract](webhook.md), [HTTP API and tokens](api.md), [ejemplos](../examples/integrations/) |
| Saber qué se envía y a quién | [What leaves your network](data-leaving-the-network.md), [SECURITY.md](../SECURITY.md) |
| Entenderlo | [How it decides](how-it-works.md), [architecture](architecture.md), [FAQ](faq.md) |
| Valorarlo | [What is tested and known limits](testing-and-limits.md), [a real detection](real-detection.md) |
| Actualizar | [Upgrading](upgrading.md), [changelog](../CHANGELOG.md) |

## Integraciones

- **Contrato del webhook.** Un canal de tipo `webhook` envía cada alerta como JSON firmado con un cuerpo versionado (`schema: 1` y un campo `event`). Está en [docs/webhook.md](webhook.md), con su [JSON Schema](webhook.schema.json). En `examples/integrations/` hay puntos de partida para [Cortex XSOAR](../examples/integrations/xsoar/README.md), [n8n](../examples/integrations/n8n/README.md) y un [script que comprueba la firma](../examples/integrations/generic/README.md). El de n8n se ha probado una vez, sin enviar a Slack ni correo. El de XSOAR no se ha probado contra el producto.
- **API con tokens.** Tus herramientas usan la misma API HTTP que la consola SOC con `Authorization: Bearer oaw_...`. Un token lee, o lee y decide, como su dueño. Nunca administra y nunca crea ni retira una regla en un WAF. La referencia está en [docs/api.md](api.md).
- **Segundo factor opcional.** Cada usuario puede activar TOTP en su propia cuenta, con códigos de recuperación. Nada lo impone. Mira la [guía de operación](soc.md#second-factor-and-api-tokens) y [lo que cubre](../SECURITY.md#what-it-does-not-protect-and-what-is-assumed).
- **Avisos.** Teams, Slack, correo y webhook, cada canal con los eventos que quiera, desde una alerta nueva hasta una regla retirada: [docs/notifications.md](notifications.md).
- `oaw export` escribe las propuestas y las decisiones como líneas JSON.

## Cómo está hecho

La mayor parte del código la escribe un agente de programación con IA bajo la dirección de un solo mantenedor, y los commits lo dicen. No te fíes sin más. Lo que puedes comprobar son más de 1.500 tests en tres versiones de Python, tipado estricto, una página que dice [qué no se ha probado](testing-and-limits.md) y un diseño en el que ni el motor ni un modelo pueden aplicar una regla.

## Cómo colaborar

| Si tienes | Puedes |
| --- | --- |
| Diez minutos | Abrir la [demo en vivo](https://psiquis.github.io/open-autonomous-waf/demo/?lang=es) en Firefox, en Safari o en el móvil y decir qué falla |
| Uno de los nueve WAF sin verificar | Pegar una regla generada en una política de pruebas y [contar qué ha pasado](https://github.com/psiquis/open-autonomous-waf/issues/new?template=waf_verification.yml). Es la aportación más útil ahora mismo |
| Una hora | Coger una [good first issue](https://github.com/psiquis/open-autonomous-waf/issues?q=is%3Aissue%20is%3Aopen%20label%3A%22good%20first%20issue%22). Varias ya tienen el test escrito y solo falta que pase |
| Tráfico real | Contar qué ha detectado, sobre todo cuando se equivoca |

En [CONTRIBUTING.md](../CONTRIBUTING.md) está la puesta en marcha. Las dudas van donde dice [SUPPORT.md](../SUPPORT.md) y las vulnerabilidades donde dice [SECURITY.md](../SECURITY.md).

Licencia [Apache 2.0](../LICENSE).
