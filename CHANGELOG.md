# Cambios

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
