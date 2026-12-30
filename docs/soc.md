# Operar Centinela en modo SOC

Guía para quien instala y mantiene el servidor. Para qué es y qué roles hay está en el [README](../README.md#modo-soc). El modelo de amenazas, en [SECURITY.md](../SECURITY.md#servidor-del-modo-soc).

Es un prototipo. El servidor se ha probado con sus pruebas automáticas y con la demo, no en producción.

## Piezas y ficheros

Un proceso (`centinela servidor`) atiende la web y vigila en un hilo. Todo lo que hay que conservar está junto a la configuración:

| Fichero | Qué es |
| --- | --- |
| `centinela.toml` (o el que indiques con `-c`) | Configuración general. Los cambios piden reiniciar |
| La base de datos (`base_datos`) y sus `-wal` y `-shm` | Inventario, usuarios, histórico, alertas y auditoría |
| `secretos.env` | Secretos de las conexiones y de los avisos. Permisos 600 |
| `ca/` | Certificados de las CA internas de tus SIEM, si hacen falta |

La carpeta de la configuración tiene que ser escribible por el proceso: ahí escribe `secretos.env`.

No ejecutes `centinela ejecutar --bucle` sobre la misma base a la vez que el servidor. El servidor ya vigila.

## Despliegue con TLS

El servidor escucha **en claro**. Fuera de `127.0.0.1` no arranca sin una de estas dos cosas.

Con un proxy inverso que ponga el TLS (recomendado):

```bash
centinela -c soc.toml servidor --escucha 127.0.0.1:8765 --detras-de-proxy --nombre soc.example.com
```

El proxy tiene que conservar la cabecera `Host`, añadir `X-Forwarded-For` con la dirección del cliente y ser el único que llegue al puerto. `--nombre` es el nombre con el que se entra; se puede repetir.

Con certificado propio, sin proxy:

```bash
centinela -c soc.toml servidor --escucha 0.0.0.0:8765 --cert soc.pem --clave soc.key --nombre soc.example.com
```

### Con Docker Compose

`compose.yaml` trae el servicio `servidor` y un Caddy de ejemplo ([`ejemplos/Caddyfile`](../ejemplos/Caddyfile)). El servidor y el proxy comparten una red interna, y el puerto del servidor no se publica. El fichero se ha validado con `docker compose config`. La composición no se ha llegado a arrancar, así que pruébala antes de fiarte.

```bash
cp ejemplos/soc.toml soc.toml                  # ajusta lo que quieras
export CENTINELA_NOMBRE=soc.example.com        # o ponlo en .env
docker compose --profile soc build
docker compose --profile soc run --rm servidor usuarios alta admin --rol admin
docker compose --profile soc up -d servidor proxy
```

`soc.toml` tiene que existir antes de arrancar y lo tiene que poder leer el uid 10001. La base de datos y `secretos.env` quedan en el volumen `datos-soc`.

## Variables y secretos

El secreto de cada conexión se guarda en `secretos.env` con el nombre `CENT_<CLIENTE>_<CONEXION>`, en mayúsculas y con `_` en lugar de `-`. La conexión `splunk-pro` del cliente `mi-banco` usa `CENT_MI_BANCO_SPLUNK_PRO`. Los avisos usan `CENT_<CLIENTE>_AVISO_<TIPO>_URL` y, si se firman, `..._FIRMA`.

- Una variable de entorno con el mismo nombre manda sobre el fichero. La web no la puede cambiar.
- Los secretos del servidor (`[llm]`, `[[avisos]]`, `[cloudflare]`) van en variables de entorno o en el mismo fichero.
- Si `secretos.env` lo puede leer el grupo u otros, Centinela se niega a leerlo.

## Usuarios y clientes desde la consola

```bash
centinela -c soc.toml usuarios alta ana --rol analista --clientes acme,globex
centinela -c soc.toml usuarios clave ana       # cambia la clave, cierra sus sesiones y la desbloquea
centinela -c soc.toml usuarios baja ana
centinela -c soc.toml usuarios lista
centinela -c soc.toml clientes alta acme --nombre ACME
centinela -c soc.toml clientes baja acme
```

Las conexiones y los servicios se dan de alta en la web. Las bajas no borran histórico ni auditoría.

## Alta de conexiones

En la ficha del cliente, paso 2. El identificador lleva minúsculas, números y guiones.

| Tipo | Dirección | Secreto | Además |
| --- | --- | --- | --- |
| Cloudflare | No hace falta | Token de API. Para leer: `Zone > Zone > Read` y `Zone > Analytics > Read`. Para crear reglas: también `Zone > Zone WAF > Edit` | |
| Splunk | La de la API de gestión, por ejemplo `https://splunk.example.com:8089` | Token | |
| Cortex XSIAM | `https://api-….paloaltonetworks.com` | Clave de API | Identificador y tipo de la clave |
| OpenSearch, Wazuh o Elasticsearch | Por ejemplo `https://opensearch.example.com:9200` | Contraseña o clave de API. Opcional | Usuario, si es con contraseña |

- Usa cuentas de solo lectura en el SIEM.
- Si el SIEM usa una CA interna, copia su certificado en `ca/` y escribe solo el nombre del fichero en «Opciones avanzadas».
- `http` sin cifrar solo se admite hacia la propia máquina, o marcando la casilla en una red de confianza.
- Al cambiar la dirección o la forma de conectar hay que volver a escribir el secreto.
- **Probar** hace una petición real. Para un SIEM necesita saber la consulta: usa **Probar lectura** al dar de alta el servicio.

### Servicios

En el paso 3 se elige el WAF, la conexión, el dominio, las rutas sensibles y cada cuánto se analiza. Con un SIEM, además, el índice o dataset y la consulta. Revisa que los nombres de los campos de la consulta son los tuyos.

Para crear reglas en Cloudflare leyendo los logs de un SIEM, elige en «Conexión de Cloudflare para crear reglas» una conexión de Cloudflare y busca el dominio. Excepciones, ajustes del motor y condiciones no están en el formulario: se envían por la API (`POST /api/clientes/ID/servicios`) con las mismas claves que en el fichero del modo local.

### Avisos

En el paso 4, por cliente: Teams, Slack o webhook. Los canales generales van en `[[avisos]]` de la configuración y reciben las alertas de todos los clientes.

## Copias de seguridad

```bash
centinela -c soc.toml copia /copias/centinela-$(date +%F).db
```

Es una copia coherente con el servidor en marcha. **No incluye** `secretos.env`, la configuración ni `ca/`: cópialos aparte y protégelos.

Con Compose: `docker compose --profile soc run --rm servidor copia /var/lib/centinela/copia.db` y saca el fichero con `docker compose --profile soc cp servidor:/var/lib/centinela/copia.db .`.

Para restaurar: para el servidor, pon la copia en el sitio de la base, borra los ficheros `-wal` y `-shm` antiguos y arranca.

## Retención

- El tráfico agregado se borra pasado el mayor `dias_base` de los servicios activos, más un día. Si no hay ningún servicio activo, no se borra.
- `retencion_dias` (400 por defecto, entre 30 y 3650) se aplica a la auditoría de administración y a las alertas sin actividad en ese plazo, con sus decisiones, notas y registros de envío. Una alerta cuya regla siga puesta en el WAF no se borra.
- El borrado lo hace el vigía en cada ciclo. El fichero de la base no encoge solo.

Si necesitas conservar más, sube el valor o exporta antes:

```bash
centinela -c soc.toml exportar --desde 2027-01-01 [--cliente acme] > decisiones.jsonl
```

## Qué se audita

- Sobre cada alerta: aprobar, rechazar, caducar, crear y retirar la regla, asignar y soltar. Con usuario, fecha y motivo. Las notas, con su autor.
- En administración: altas, cambios y bajas de clientes, conexiones, servicios y usuarios, cambios de clave y desbloqueos. Lo hecho desde la consola firma como `consola`.
- No se audita: entrar y salir, consultar, descargar o copiar una regla, ni probar una conexión. Los intentos fallidos van al registro del proceso.

## Actualizar

1. Haz una copia.
2. Para el servidor, instala la versión nueva y arranca. La base se migra sola.
3. Comprueba con `centinela -c soc.toml comprobar`.

### Al pasar de 0.3.0 a 0.3.1

- Centinela deja de crear reglas hasta que cada servicio tenga `permite_aplicar` (casilla en su ficha).
- Las direcciones internas de SIEM y avisos hay que ponerlas en `[red] permitidos`, o dejarán de usarse.
- Las variables `HTTPS_PROXY` se ignoran salvo con `[red] usar_proxy = true`.
- Calcular una clave ocupa ahora unos 128 MB, y se hacen hasta dos a la vez.

Una versión anterior no abre una base ya migrada (la 0.3 usa el esquema 4). Para volver atrás hay que restaurar la copia.

## Vigilar el servidor

- `GET /api/salud`, sin sesión: `ok`, `atraso_maximo_minutos`, `vigia`, `servicios_ok`, `servicios_con_error`, `avisos_atascados` y `reglas_pendientes_de_retirar`. Con sesión añade `servicios`, con el estado de cada uno que puedas ver. La petición tiene que llevar un `Host` admitido.
  - Responde **503** si el vigía o el hilo de avisos no están en marcha, o si el vigía lleva más de 900 segundos sin avanzar. En los demás casos responde 200.
  - `ok` es falso, con 200, si algún servicio falla o va atrasado (también uno que aún no tiene datos), si un aviso lleva más de 15 minutos sin entregarse o si queda una regla por retirar. Vigila el código y el campo.
- `centinela -c soc.toml salud`: termina con error si algún servicio va atrasado.
- `--log-json` para llevar el registro al SIEM.

## Cuando algo falla

| Síntoma | Qué mirar |
| --- | --- |
| No arranca: «no es una dirección local» | Falta `--detras-de-proxy` o `--cert` y `--clave` |
| 403 «dirección no permitida» | El nombre del navegador no está en `--nombre`, o el proxy cambia `Host` |
| No se puede entrar | Cuenta bloqueada (5 fallos) o 10 fallos de ese usuario desde esa dirección (429). Espera 15 minutos, o desbloquea |
| La sesión se cierra sola | 60 minutos sin actividad (`inactividad_minutos`) o 12 horas desde la entrada |
| Todas las entradas van lentas | Falta `--detras-de-proxy` y todos llegan con la IP del proxy, que acumula los fallos de todos |
| Servicio «Con error» | La ficha del cliente muestra el motivo al administrador; el detalle está en el registro. Prueba la conexión y la consulta |
| Servicio «Con retraso» | El SIEM no entrega la ventana completa, o el ciclo no da abasto. Sube `retraso_minutos` si los logs llegan tarde |
| «Sin datos todavía» o sin reglas | Falta histórico: por defecto necesita 6 de 7 días |
| Tres fallos cargando histórico | Vigila con lo que haya y sigue reintentando, cada vez más espaciado (como mucho cada hora). Se ve en la salud |
| «Histórico desfasado» | Ha cambiado cómo se agrupan rutas o User-Agent. Pulsa «Recargar histórico» en la ficha |
| Alerta «ventana no analizada por volumen» | Una ventana ha fallado 5 veces: puede ser un ataque volumétrico. Mira el WAF y el SIEM |
| «dirección no permitida» al guardar o probar | Es un destino interno: añádelo a `[red] permitidos` |
| No llegan los avisos | La ficha del cliente dice qué canal falla. Se reintenta con esperas crecientes |
| La regla sigue en Cloudflare | El servidor estaba parado o Cloudflare falló. Se reintenta en cada ciclo. Si la alerta dice «No se ha podido retirar: hazlo a mano», sigue los pasos de abajo |
| El servidor ha estado parado | Analiza como mucho el último día. Al arrancar carga el hueco anterior como histórico, sin alertas |

### Retirar una regla a mano

1. En el panel de Cloudflare, abre el dominio y entra en **Security > WAF > Custom rules**.
2. Busca la regla por su descripción, que empieza por `Centinela <identificador de la alerta>`. Su referencia en la API es `centinela_<identificador>`.
3. Bórrala.

Centinela la busca en el siguiente reintento y, si ya no está, la da por retirada. Mientras tanto la salud la cuenta en `reglas_pendientes_de_retirar`.

Cada descripción lleva además `[inst:…]`, que identifica a la instalación que la creó. Centinela no borra las reglas de otra instalación: solo avisa en el registro.

## Límites conocidos

- Un solo proceso y un solo hilo vigía. Los servicios se revisan uno detrás de otro: un SIEM lento retrasa a los demás. No hay medidas de cuántos servicios aguanta.
- SQLite en disco local. Sin alta disponibilidad ni reparto entre nodos.
- Sin SSO (SAML u OIDC) ni segundo factor.
- Sin paginación. La cola enseña las 500 primeras alertas de los filtros elegidos y la auditoría las 500 últimas entradas de cada tabla. El buscador de la cola solo busca en lo que se muestra.
- Escritura directa solo en Cloudflare.
- No se pueden borrar definitivamente clientes, conexiones, servicios ni usuarios.
- Los límites del motor son los del [README](../README.md#límites-conocidos).
