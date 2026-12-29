# Cambios

## 0.1.0

Primera versión. Parte del prototipo del artículo de ciberseguridad.blog, con estos cambios de fondo:

- La condición de ruta se prueba y se compila con el mismo significado. En el prototipo podían no coincidir.
- El motor solo propone condiciones que el WAF de destino expresa con exactitud.
- Hace falta al menos una señal hostil. No basta con que un cliente parezca automatizado.
- La comparación tiene en cuenta la hora del día.
- El tráfico de un ataque avisado no pasa a formar parte de la línea base, salvo que alguien rechace la propuesta.
