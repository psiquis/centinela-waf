# Cambios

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
