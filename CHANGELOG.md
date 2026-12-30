# Cambios

## 0.4.0

Segunda tanda de la auditoría: falsos positivos, ataques que no se veían, operación del SOC y estructura.

### Hay que saber al actualizar

- La base pasa al esquema 6 y se migra sola desde cualquier anterior. Una versión anterior no la abre.
- Aparece un aviso nuevo, «volumen fuera de lo normal», que nunca lleva regla.
- El servidor vigila hasta cuatro servicios a la vez (`trabajadores`, de 1 a 16).
- Las alertas guardan rutas de muestra (enmascaradas), redes y herramientas del tráfico que las provocó.
- Cerrar una alerta por la API como `legitimo` o `confirmada_fuera` exige motivo. `rechazar` sigue valiendo.

### Detección

- Las peticiones que el WAF ya había frenado no cuentan como tráfico ni como error. Los 5xx se cuentan aparte y se avisa si el origen está caído.
- Actores conocidos por servicio (ASN, User-Agent o los dos, con caducidad): se apartan del análisis y ninguna regla los toca.
- Alerta de volumen: peticiones o fallos de una ruta sensible, o total, muy por encima de la misma hora de otros días.
- El User-Agent codificado en URL se descodifica. Si faltan campos en los logs, se dice cuáles.
- `centinela evaluar` añade cuatro casos legítimos con errores y cinco ataques discretos, con y sin actores conocidos.

### Operación

- Estados de cierre nuevos: tráfico legítimo y ataque gestionado fuera. Las reglas puestas a mano se pueden marcar como puestas y como quitadas.
- Contexto en cada alerta, consulta lista para el SIEM y aviso de la misma huella en otros servicios.
- Despliegues anunciados, métricas e informe en CSV por cliente. Cola ordenable y filtrable por asignación, pantalla «Resumen» y excepciones desde la ficha del servicio.
- La auditoría registra entradas, salidas y descargas, y se puede reenviar por syslog o webhook firmado (`[auditoria]`).
- Órdenes `aprobar`, `rechazar`, `legitimo`, `confirmada-fuera`, `marcar-aplicada` y `marcar-retirada`.
- Plantillas de campos para Akamai, AWS ALB, CloudFront, Azure Front Door y F5 XC. Solo la de Cloudflare está verificada.

### Por dentro

- Agregados por hora para la línea base y carga del histórico por rangos (ficheros, OpenSearch y Splunk con `{paso}`).
- Un solo servidor HTTP para el panel y el SOC, un solo camino de decisión y registros de fuentes, WAF y aplicadores.
- La CI construye la rueda, la instala en limpio y arranca la demo. Versiones fijadas en `restricciones.txt`.

## 0.3.1

Correcciones de la auditoría de la 0.3.0 (primera tanda: seguridad del ciclo, motor y servidor).

### Hay que hacer algo al actualizar

- Crear reglas en el WAF pide `permite_aplicar` en cada servicio. Sin él, como en toda configuración de la 0.3.0, no se crea ninguna.
- La acción por defecto en Cloudflare es `log` y en F5 es `NEXT_POLICY`. Las acciones que notan los visitantes piden `permite_afectar_visitantes`, y las de bloqueo, `permite_bloqueo`.
- `opciones_waf` solo admite claves y valores de una lista cerrada.
- Las direcciones internas puestas desde la web están cerradas salvo las de `[red] permitidos`. Los proxies del entorno se ignoran salvo con `usar_proxy`.
- La base pasa al esquema 5 y se migra sola. Una versión anterior no la abre.
- scrypt sube a n=131072 (unos 128 MB por cálculo). Las claves se rehacen al entrar.

### Motor

- La cobertura se mide sobre el exceso total de la ventana, y puede proponer hasta tres reglas.
- Las excepciones protegen también el tráfico exceptuado de la ventana. El colateral se comprueba además en cada mitad del histórico.
- Con 14 días de base o más compara también con el mismo día de la semana.
- Sin IP no da por hecho que sea un solo cliente. Los registros sin ruta o método son inválidos.
- Si cambia cómo se agrupan rutas o User-Agent, no se usa el campo que difiere hasta recargar el histórico.
- Menos memoria con mucha cardinalidad y sin límite de reglas en la consulta de la línea base.

### Ciclo, WAF y vigía

- Un fallo en un servicio o un canal no para a los demás. Las entregas van en su propio hilo, con esperas crecientes.
- La creación de una regla se apunta antes de llamar a Cloudflare, se concilia si se pierde la respuesta y las retiradas fallidas se ven y se reintentan.
- Una regla caducada no silencia un ataque que vuelve. Las alertas pendientes que siguen se recuerdan.
- Una ventana que falla siempre se da por ilegible y avisa. El histórico se reintenta sin límite de veces.
- Cada servicio purga su histórico. Tiempo máximo por servicio en cada pasada.
- Parada larga: el hueco se carga como histórico al arrancar.

### Seguridad y servidor

- Doble aprobación cuando la acción afecta a los visitantes. La auditoría y la regla dicen quién aprobó y quién aplicó.
- El límite de intentos solo cuenta fallos. Las sesiones caducan por inactividad. La clave nueva tiene que ser distinta.
- Límites de tamaño de respuesta, paginación de cola y auditoría, tope de notas, de conexiones y plazo por petición.
- `/api/salud` informa de servicios, avisos y reglas pendientes, y responde 503 si el vigía no avanza.
- El texto de error de los servidores remotos va al registro, no a la interfaz.
- `compose.yaml`: red interna con el proxy, plazo de parada y versiones de imagen fijas.

## 0.3.0

Modo SOC: un servidor para varios clientes y analistas. El modo local funciona como antes, salvo la retención.

- Clientes, conexiones y servicios en la base de datos. Los secretos siguen fuera, en `secretos.env` o en el entorno.
- Usuarios con rol (administrador, analista, solo lectura) y aislamiento por cliente. Claves con scrypt, bloqueo tras cinco fallos y límite de intentos por dirección.
- Orden `centinela servidor` con API, vigilancia en segundo plano y modo `--demo`.
- Panel web del SOC: cola con prioridad, filtros y búsqueda, detalle con notas y asignación, clientes y su estado, usuarios, auditoría y cambio de clave. El detalle se refresca solo y avisa si otra persona ha actuado.
- Avisos y token de Cloudflare por cliente, con reintento canal a canal. Se puede dejar a un cliente fuera del modelo.
- Órdenes `clientes`, `usuarios`, `copia` y `exportar`.
- Rechazar por la API exige motivo, y los errores de la interfaz no usan nombres internos de campos.
- Nueva retención, `retencion_dias` (400 por defecto). **También en modo local:** las alertas sin actividad en ese plazo se borran, con su historial.
- La base pasa al esquema 4 y se migra sola desde cualquier anterior. Una versión anterior no la abre.
- Corregido el fallo «database is locked» al abrir a la vez una base recién creada.
- `compose.yaml` con el servidor detrás de un proxy de ejemplo.

## 0.2.0

- Panel local con asistente: eliges WAF, dominios, origen de los logs y modelo.
- Conexión con Cloudflare: lista de dominios, tráfico desde sus analíticas y, si lo activas, creación y retirada de la regla aprobada.
- Debate entre dos analistas y un juez, con la opción de mezclar un modelo local y Claude.
- Correcciones salidas de una semana de tráfico real: el 429 propio ya no cuenta como error, y se sugiere un límite por IP cuando casi todo viene de un solo cliente.
- Cuenta simulada para probarlo todo sin credenciales.

## 0.1.0

Primera versión. Parte del prototipo del artículo de ciberseguridad.blog, con estos cambios de fondo:

- La condición de ruta se prueba y se compila con el mismo significado. En el prototipo podían no coincidir.
- El motor solo propone condiciones que el WAF de destino expresa con exactitud.
- Hace falta al menos una señal hostil. No basta con que un cliente parezca automatizado.
- La comparación tiene en cuenta la hora del día.
- El tráfico de un ataque avisado no pasa a formar parte de la línea base, salvo que alguien rechace la propuesta.
