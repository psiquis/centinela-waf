# Seguridad

Si encuentras una vulnerabilidad, usa **Security > Report a vulnerability** en este repositorio o escribe a hola@ciberseguridad.blog. No abras una incidencia pública.

## Qué protege el diseño

- **Escribir es opcional y lo decide una persona.** Por defecto solo lee. Para crear reglas en Cloudflare hay que activar `permitir_aplicar`, permitirlo en el servicio (`permite_aplicar`), dar al token el permiso de edición del WAF y aprobar cada regla. Primero queda escrito quién la aprueba y después se toca el WAF. En el SIEM basta un usuario de solo lectura.
- **El panel del modo local no sale de tu equipo.** Escucha en 127.0.0.1, pide una clave nueva en cada arranque, comprueba el nombre del servidor y no carga nada de fuera.
- **El atacante no escribe en las reglas.** El JA4, el ASN, el método, la ruta y el User-Agent se validan contra formatos o listas cerradas antes de formar parte de una regla.
- **El atacante no le habla al LLM.** El modelo recibe números y etiquetas. Nunca ve un User-Agent ni una ruta completa, y su respuesta se valida y se limpia antes de enviarla al canal de avisos.
- **Datos personales.** La IP del tráfico analizado se usa en memoria para contar clientes y no se guarda. Qué queda en disco se detalla más abajo.
- **Secretos.** En variables de entorno o en `secretos.env`, que se crea con permisos solo para tu usuario y se rechaza si los tiene más abiertos. Las claves no vuelven al navegador. Se exige HTTPS, se valida el certificado y no se siguen redirecciones.

## Qué no protege

- Quien pueda escribir en los logs del SIEM puede influir en lo que se detecta.
- Quien pueda ejecutar `centinela aprobar` se identifica con el nombre que quiera. El control de acceso es el de la máquina.
- Un atacante paciente puede envenenar la línea base o quedarse por debajo del umbral. Mira los límites en el README.

## Servidor del modo SOC

`centinela servidor` expone una web con usuarios y guarda datos de varios clientes. Es un prototipo y no ha pasado una auditoría de seguridad externa.

### Qué protege

- **Aislamiento entre clientes.** Cada consulta de la API se filtra por los clientes del usuario. Lo ajeno responde 404, igual que lo que no existe. Es un control de la aplicación: todos los clientes comparten proceso, base de datos y fichero de secretos.
- **Claves.** Se guardan con scrypt (n=131072, r=8, p=1; unos 128 MB por cálculo) y sal propia. Mínimo 12 caracteres. La respuesta es la misma, y cuesta lo mismo, para un usuario que no existe. Solo se calculan dos a la vez, así que el servidor necesita hasta 256 MB para esto. Las claves guardadas con un coste menor se rehacen al entrar.
- **Sesiones.** Token aleatorio en una cookie `HttpOnly` y `SameSite=Strict`, con `Secure` si hay TLS o se arranca con `--detras-de-proxy`. En la base solo está su SHA-256. Duran 12 horas como mucho y se cierran tras 60 minutos sin actividad de la persona (`inactividad_minutos`). Cambiar la clave o dar de baja al usuario las cierra.
- **Fuerza bruta.** 5 fallos bloquean la cuenta 15 minutos. Además, 10 intentos fallidos de un usuario desde una dirección en 15 minutos devuelven 429. Desde 30 fallos, las entradas de esa dirección se comprueban de una en una, sin rechazar a quien acierta. Estos contadores viven en memoria y se pierden al reiniciar.
- **CSRF.** Todo lo que cambia algo exige la cabecera `X-Centinela: 1` y cuerpo JSON, además de la cookie `SameSite=Strict`.
- **Página.** CSP sin recursos externos y con un nonce por respuesta. La interfaz no usa `innerHTML`. Cabeceras contra marcos y caché.
- **Nombre del servidor.** Se valida la cabecera `Host`, para que otra web no llegue haciendo que su dominio apunte aquí.
- **Arranque.** Fuera de la dirección local no arranca sin certificado, salvo que se indique `--detras-de-proxy`.
- **Destinos.** Las direcciones que se escriben en la web (SIEM, canales de aviso) no pueden ser internas salvo las de `[red] permitidos`. Las de enlace local y de metadatos de la nube no se abren nunca.
- **Secretos.** La base de datos solo guarda el nombre de la variable. La API no devuelve ningún secreto. Cambiar la dirección de una conexión obliga a volver a escribirlo, para que no se pueda enviar a otro servidor.

### La contrapartida del bloqueo

Quien conozca un nombre de usuario puede bloquearlo a propósito fallando cinco veces, y repetirlo cada 15 minutos. El límite por dirección lo frena en parte. Un administrador desbloquea desde **Usuarios**. Si el bloqueado es el único administrador, desde la máquina: `centinela usuarios clave NOMBRE`.

### Qué no protege y qué se asume

- **Hay un proxy con TLS** delante, o certificado propio. Con `--detras-de-proxy` el servidor habla en claro: la red entre el proxy y Centinela tiene que ser de confianza, y el puerto no debe ser accesible por nadie más.
- **La dirección del cliente la pone el proxy.** Con `--detras-de-proxy` se cree la última entrada de `X-Forwarded-For`. Si se puede llegar al servidor sin pasar por el proxy, cualquiera la falsifica y esquiva el límite por dirección.
- **Red de gestión.** No está pensado para publicarse en Internet. No hay segundo factor ni inicio de sesión único.
- **Saturación.** Hay un tope de 128 conexiones a la vez y 20 segundos para que llegue cada petición. No protege de un atacante que ocupe todos los huecos: limitar por dirección le toca al proxy.
- **Quien tenga la máquina lo tiene todo.** `secretos.env` está en claro con permisos 600 y la base de datos no va cifrada. Las órdenes `centinela usuarios`, `clientes`, `copia` y `exportar` no piden sesión.
- **Los administradores son de confianza.** Eligen las direcciones a las que el servidor se conecta, también las de la red interna.
- **Los canales generales reciben las alertas de todos los clientes.** Los `[[avisos]]` de la configuración del servidor deben ser solo del SOC.
- **La auditoría no es a prueba de manipulación.** Es una tabla más. Registra entradas, salidas y descargas, pero no las consultas. Si la necesitas fuera, reenvíala con `[auditoria]` (syslog sin TLS o webhook firmado). Los cambios de administración no salen en `centinela exportar`.

### Qué datos de clientes guarda

| Dato | Contenido | Cuánto tiempo |
| --- | --- | --- |
| Tráfico agregado | Cuentas por ventana de: JA4, ASN, nombres de navegador o herramienta de una lista, método y prefijo de ruta configurado; con errores 4xx, sondeos y estáticos | El mayor `dias_base` de los servicios activos, más un día |
| Alertas | Dominio, evidencias (esos mismos valores), número de peticiones y de IP distintas, hasta diez rutas de muestra, regla y explicación del modelo | `retencion_dias` (400) desde la última actividad |
| Decisiones y notas | Usuario, fecha y texto libre que escriba el analista | Lo que dure su alerta |
| Cambios de administración | Usuario, fecha y qué cambió. De las direcciones, solo esquema y servidor | `retencion_dias` |
| Inventario | Nombre y contacto del cliente, direcciones de sus SIEM, dominios y rutas | Siempre. Las bajas no borran |
| Sesiones | Huella del token, usuario y caducidad. Sin dirección IP | Hasta que caducan |

No se guardan IP ni User-Agent completos del tráfico. De las rutas completas se guardan hasta diez muestras por alerta, con lo que parece un correo o un token sustituido por «…»: otros datos personales en una ruta (un número de cliente, un nombre) se quedan. La única IP que se trata es la de quien intenta entrar en el servidor: está en memoria durante 15 minutos y, si falla, **queda escrita en el registro del proceso** (`inicio de sesión fallido desde …`). Cuánto se conserva ese registro depende de tu sistema. El servidor no registra cada petición; tu proxy puede que sí.

Fuera de la máquina salen: los avisos (dominio, cifras y regla) hacia Teams, Slack o el webhook, y las cifras y etiquetas hacia el modelo, si está configurado y el cliente lo permite. No hay borrado definitivo de un cliente desde la herramienta.
