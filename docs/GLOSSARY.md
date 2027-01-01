# Glossary

Terms used in the code, the API, the pages and the documentation, with the Spanish word that the Spanish texts use. The product is **Open Autonomous WAF** (**OAW**); the command and the Python package are `oaw`.

## Four words that are easy to mix up

| Say | Means | Do not call it |
| --- | --- | --- |
| **SOC console** | The web pages of `oaw server`, for several clients and analysts | "the panel" |
| **local panel** | The web page of `oaw panel`, on one machine, for one person | "the console" |
| **review panel** | The up to three model reviewers that vote on an alert, plus the writer ([models.md](models.md)) | "the LLM panel", "the debate" |
| **command line** | The `oaw` command in a terminal | "the console" |

Two leftovers keep the old word because changing them would break configurations and audit logs: the notification type `console` (print to the terminal) and the author `console` that the audit log gives to what is done from the command line.

In the pages a **tenant** is called a "client". A **brief** is the short text of an alert: what changed, why it may be an attack, what the rule does. A **pass** is one round of the watcher over the services.

## Terms

| Spanish | English | Notes |
| --- | --- | --- |
| propuesta | proposal | "alert" in the SOC pages, where an analyst sees it |
| cliente (of the SOC) | tenant | "Client" in visible texts; code, API and database always say `tenant` |
| servicio | service | |
| conexión | connection | |
| línea base | baseline | |
| histórico | history | loading it is a `backfill` |
| ventana | window | |
| regla | rule | |
| motor | engine | |
| señal | signal | |
| salto | shift | a value that has grown |
| veredicto | verdict | `attack`, `benign`, `unsure` |
| actor conocido | known actor | |
| despliegue (a release) | deployment window | `deployment` in commands and routes |
| vigía | watcher | |
| almacén | store | |
| inventario | inventory | |
| compiladores | compilers | |
| aplicadores | appliers | |
| fuentes | sources | |
| avisos (channels) | notifications | |
| aviso (on a rule) | warning | |
| auditoría | audit log | |
| asistente | wizard | |
| administrador, analista, solo lectura | admin, analyst, read-only | |
| perfil de acceso | access profile | Clients and one role, given to several users |
| pendiente | pending | |
| aprobada | approved | |
| aplicada | applied | |
| rechazada | rejected | |
| caducada | expired | |
| legítimo | legitimate | |
| confirmada fuera | handled_elsewhere | |
| clave (of a user) | password | |
| clave (of an API) | key | |
| secreto | secret | |
| dominio | domain | |
| zona (Cloudflare) | zone | |
| ruta sensible | sensitive path | |
| huella | fingerprint | |
| sondeo | probing | |
| colateral | collateral | |
| cobertura | coverage | |
| retirar (a rule) | withdraw | |
| dónde aplicar la regla | deployment target, "Deploy to" | per service and WAF; not a deployment window |
| resumen (all clients) | overview | one row per client |
| dar de baja | remove | nothing is deleted |
