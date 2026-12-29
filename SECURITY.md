# Seguridad

Si encuentras una vulnerabilidad, usa **Security > Report a vulnerability** en este repositorio o escribe a hola@ciberseguridad.blog. No abras una incidencia pública.

## Qué protege el diseño

- **Sin permisos de escritura.** Centinela no se conecta al WAF. Entrega un texto y lo aplica una persona. En el SIEM le basta un usuario de solo lectura limitado a los índices del WAF.
- **El atacante no escribe en las reglas.** El JA4, el ASN, el método, la ruta y el User-Agent se validan contra formatos o listas cerradas antes de formar parte de una regla.
- **El atacante no le habla al LLM.** El modelo recibe números y etiquetas. Nunca ve un User-Agent ni una ruta completa, y su respuesta se valida y se limpia antes de enviarla al canal de avisos.
- **Datos personales.** La IP se usa en memoria para contar clientes y no se guarda. En disco solo quedan cuentas agregadas, reglas y el nombre de quien las revisa.
- **Secretos.** Solo en variables de entorno. Se exige HTTPS, se valida el certificado y no se siguen redirecciones.

## Qué no protege

- Quien pueda escribir en los logs del SIEM puede influir en lo que se detecta.
- Quien pueda ejecutar `centinela aprobar` se identifica con el nombre que quiera. El control de acceso es el de la máquina.
- Un atacante paciente puede envenenar la línea base o quedarse por debajo del umbral. Mira los límites en el README.
