# Plan 0.3: Centinela para un SOC multicliente

## Estado (versión 0.3.0)

Hechos los paquetes 1 a 4. Cambios sobre lo planeado:

- El esquema es el 4, no el 3: completa las bases del esquema 3 creadas a medio desarrollo.
- Se añadió la retención (`retencion_dias`), que no estaba en el plan.
- Añadido `POST /api/mi-clave`.

Sin hacer o sin comprobar:

- La «Revisión final» con cuatro revisores independientes.
- Arrancar la composición de `compose.yaml` y validar el `Caddyfile`.
- Probar el servidor con un SIEM o un WAF reales.
- Lo de «Lo que queda fuera a propósito», al final de este documento.

Estado de partida: versión 0.2, un solo usuario, un solo inventario en `centinela.toml`, panel en 127.0.0.1 y conexión directa solo con Cloudflare. Este plan lo convierte en una herramienta que un SOC puede usar para varios clientes, con varios analistas y con cualquier combinación de WAF y SIEM de las ya soportadas.

## Decisiones de diseño (no se discuten durante la ejecución)

1. **Dos modos.** El modo local sigue igual (`centinela panel`, TOML, sin usuarios). El modo SOC es nuevo (`centinela servidor`) y guarda el inventario en la base de datos.
2. **Identificador de servicio compuesto.** En modo SOC un servicio se identifica como `cliente/servicio`. Ese texto es el que va en la columna `servicio` de las tablas actuales, así no cambia ni el motor ni la línea base. En modo local el cliente implícito es `local` y el identificador sigue siendo el nombre a secas.
3. **Los secretos no entran en la base de datos.** Siguen en `secretos.env` (permisos 600) o en variables de entorno. La base de datos solo guarda el nombre de la variable. El panel nunca devuelve un secreto.
4. **Escritura en el WAF: solo Cloudflare.** Para AWS, Azure, Akamai y F5 la regla se entrega (copiar, descargar o webhook hacia el gestor de cambios del cliente). No se añade escritura directa que no se pueda probar contra el producto real. Sí se deja una interfaz `Aplicador` para quien quiera añadirla.
5. **Sin dependencias nuevas.** Solo biblioteca estándar y numpy. Contraseñas con `hashlib.scrypt`.
6. **Aislamiento entre clientes por defecto.** Toda consulta de la API se filtra por los clientes del usuario. Lo que no puede ver responde 404, no 403.
7. **Estilo del proyecto.** Identificadores y mensajes en español, `mypy --strict`, `ruff` con la configuración existente, líneas de 120, funciones cortas, sin comentarios que repitan el código. Nada de `innerHTML` en el panel.

## Paquete 1. Núcleo: inventario, usuarios y almacén

Ficheros: `almacen.py`, `config.py`, `servicio.py`, `cli.py`, nuevos `inventario.py` y `acceso.py`, pruebas nuevas `tests/test_inventario.py` y `tests/test_acceso.py`.

### 1.1 Esquema 3 (migración desde 1 y 2 sin pérdida)

```
clientes   (id TEXT PK, nombre TEXT, contacto TEXT, activo INTEGER, usar_llm INTEGER, avisos TEXT JSON, creado INTEGER)
conexiones (cliente TEXT, id TEXT, tipo TEXT, datos TEXT JSON, secreto_env TEXT, PRIMARY KEY (cliente, id))
servicios  (cliente TEXT, id TEXT, config TEXT JSON, activo INTEGER, creado INTEGER, PRIMARY KEY (cliente, id))
usuarios   (nombre TEXT PK, clave TEXT, rol TEXT, clientes TEXT JSON, activo INTEGER, creado INTEGER, fallos INTEGER, bloqueado_hasta INTEGER)
sesiones   (huella TEXT PK, usuario TEXT, creada INTEGER, caduca INTEGER)
notas      (id INTEGER PK AUTOINCREMENT, propuesta TEXT, fecha INTEGER, usuario TEXT, texto TEXT)
propuestas + columnas: cliente TEXT NOT NULL DEFAULT 'local', asignada TEXT, prioridad INTEGER NOT NULL DEFAULT 2
índice propuestas (cliente, estado)
```

- `clientes.id` y `servicios.id`: `[a-z0-9][a-z0-9-]{0,39}`. El cliente `local` está reservado.
- La migración rellena `propuestas.cliente` con `local`.
- `Almacen.propuestas()` acepta `clientes: Iterable[str] | None` y `estado`; `propuesta(pid, clientes=None)` lanza el mismo error de "no existe" si el cliente no está permitido.

### 1.2 `inventario.py`

- Altas, cambios y bajas lógicas de clientes, conexiones y servicios sobre `Almacen`, con validación. Un servicio se valida con la función existente `config._servicio`, así un servicio guardado es siempre un servicio que arranca.
- `config_soc(base: Config, almacen) -> Config`: devuelve un `Config` cuyo `servicios` es `{"cliente/servicio": Servicio}` solo con clientes y servicios activos. `Servicio` gana los campos `cliente: str = "local"`, `secreto_waf_env: str = ""` y `usar_llm: bool = True`.
- Nombre de las variables de secretos: `CENT_<CLIENTE>_<CONEXION>` en mayúsculas, con `_` en lugar de `-`. Función única para calcularlo.
- `escribe_secreto(ruta_secretos, nombre, valor)`: reescritura atómica con permisos 600, sin tocar el resto de líneas.
- Borrar un cliente es una baja lógica (`activo = 0`): no se borra histórico ni auditoría.

### 1.3 `acceso.py`

- `alta_usuario(nombre, clave, rol, clientes)`, `cambia_clave`, `desactiva`. Clave mínima de 12 caracteres. Formato guardado: `scrypt$n$r$p$sal_hex$hash_hex` con n=2**15, r=8, p=1.
- `entra(nombre, clave, ahora) -> token | None`: comparación en tiempo constante, también cuando el usuario no existe (se calcula un hash de relleno). 5 fallos bloquean 15 minutos. El token es `secrets.token_urlsafe(32)` y en la base solo se guarda su SHA-256. Sesión de 12 horas.
- `sesion(token, ahora) -> Usuario | None`, `sale(token)`, limpieza de sesiones caducadas.
- Roles: `admin` (todo, todos los clientes), `analista` (ve y decide en sus clientes), `lectura` (solo ve sus clientes). `Usuario.puede(accion, cliente)` es el único sitio donde se decide.
- Toda decisión queda en `auditoria` con el nombre de usuario real, no con un texto libre.

### 1.4 `servicio.py` y prioridad

- `Centinela` funciona igual con el `Config` de modo SOC. El token de Cloudflare se resuelve por servicio (`secreto_waf_env`) y, si falta, por el global de `[cloudflare]`.
- Los avisos de una propuesta van a los canales globales y a los del cliente.
- Si `usar_llm` del cliente es falso, no se llama al modelo para ese cliente.
- Prioridad al crear la propuesta: 1 (alta) si hay regla y el veredicto no es benigno, o si hay señal `puerta_sensible`; 3 (baja) si no hay regla y el veredicto es `duda` o no hay modelo; 2 en el resto.
- Un fallo en un servicio no detiene a los demás (ya es así en `ciclo`; añadir prueba con dos clientes).

### 1.5 CLI

```
centinela clientes [alta ID --nombre N | baja ID | lista]
centinela usuarios [alta NOMBRE --rol R --clientes a,b | clave NOMBRE | baja NOMBRE | lista]   (la clave se pide con getpass)
centinela copia DESTINO          (copia en caliente con la API de backup de SQLite)
centinela exportar --desde FECHA [--cliente ID]   (propuestas y decisiones en JSON por líneas, para llevarlas al SIEM)
```

Las órdenes existentes aceptan identificadores `cliente/servicio` en modo SOC.

### Criterios de aceptación del paquete 1

- Una base de la versión 2 con propuestas se abre, migra y conserva todo.
- Prueba de aislamiento en almacén: con `clientes=["a"]` no aparece ni se puede leer nada de `b`.
- Pruebas de acceso: clave corta rechazada, bloqueo tras 5 fallos, sesión caducada, token no guardado en claro, usuario inexistente tarda lo mismo.
- `ruff check`, `ruff format --check`, `mypy` y `pytest` en verde, sin bajar del 88 % de cobertura.

## Paquete 2. Servidor y API

Ficheros: nuevo `servidor.py`, `panel.py` (se conserva el modo local), `cli.py`, pruebas `tests/test_servidor.py`.

- `centinela servidor --escucha 127.0.0.1:8765 [--cert F --clave F] [--nombre soc.example.com] [--detras-de-proxy] [--demo]`.
  - Si la dirección no es de bucle local, exige `--cert` y `--clave`, o `--detras-de-proxy` de forma explícita. Sin eso, no arranca y explica por qué.
  - Cabecera `Host` validada contra los nombres permitidos. Galleta `HttpOnly; SameSite=Strict; Path=/` y `Secure` cuando hay TLS o proxy. Toda petición que cambia algo exige la cabecera `X-Centinela: 1`. CSP con nonce como ahora. Cuerpo máximo de 200 kB.
- Trabajo de fondo: un hilo que ejecuta `ciclo()` sobre el inventario de la base de datos y lo recarga cuando cambia. El histórico de un servicio nuevo se carga en ese hilo, no en la petición.
- API (JSON). Entre paréntesis, quién puede:

```
POST /api/entrar {usuario, clave}            (cualquiera; respuesta idéntica para usuario o clave incorrectos)
POST /api/salir                              (sesión)
GET  /api/sesion                             (sesión) usuario, rol, clientes visibles
GET  /api/cola?cliente=&estado=&prioridad=   (sesión) propuestas visibles, ordenadas por prioridad y fecha
GET  /api/propuesta/ID                       (sesión) detalle, regla compilada, notas e historial
POST /api/propuesta/ID/decide {accion, motivo}   (analista, admin) aprobar | aplicar | rechazar
POST /api/propuesta/ID/asigna {usuario|null}     (analista, admin)
POST /api/propuesta/ID/nota {texto}              (analista, admin)
GET  /api/clientes                           (sesión) solo los visibles, con salud de cada servicio
POST /api/clientes {id, nombre, contacto, usar_llm, avisos}        (admin)
POST /api/clientes/ID {…cambios, activo}                           (admin)
GET  /api/clientes/ID/conexiones             (admin)   nunca devuelve secretos, solo si están puestos
POST /api/clientes/ID/conexiones {id, tipo, datos, secreto}        (admin)
POST /api/clientes/ID/conexiones/CID/prueba                        (admin) lee la última ventana y cuenta
POST /api/clientes/ID/zonas {conexion}                             (admin) dominios de Cloudflare
POST /api/clientes/ID/servicios {id, waf, conexion, …}             (admin) valida con config._servicio
POST /api/clientes/ID/servicios/SID {…cambios, activo}             (admin)
GET  /api/usuarios, POST /api/usuarios, POST /api/usuarios/NOMBRE  (admin)
GET  /api/auditoria?cliente=&desde=          (sesión, filtrado por clientes visibles)
GET  /api/salud                              (sin sesión) solo {ok, atraso_maximo_minutos}
```

- Las URL de las conexiones se validan con `http.valida_url`. Como el servidor hace peticiones a direcciones que escribe un administrador, solo un `admin` puede crear conexiones.
- `--demo`: arranca con la cuenta simulada, dos clientes (`acme` con tienda.example y clientes.example sobre Cloudflare, `globex` con blog.example sobre AWS) y tres usuarios de ejemplo cuyas claves se generan al arrancar y se escriben en la consola.

### Criterios de aceptación del paquete 2

- Pruebas con un servidor real en un puerto libre: sin sesión todo da 401 salvo entrar y salud; un analista de `acme` recibe 404 en cualquier recurso de `globex` (cola, propuesta, decidir, auditoría); `lectura` no puede decidir; un analista no puede dar de alta nada; la respuesta de conexiones no contiene el secreto; arranque rechazado en `0.0.0.0` sin TLS ni `--detras-de-proxy`; `Host` ajeno rechazado.
- Recorrido completo en demo: entrar, ver cola con alertas de los dos clientes, aprobar y aplicar en el de Cloudflare, y comprobar que en el de AWS solo se ofrece copiar.

## Paquete 3. Panel SOC

Fichero: nuevo `soc.html` (el `panel.html` actual se queda para el modo local). Mismo lenguaje visual y mismas reglas: un solo fichero, sin recursos externos, sin `innerHTML`, accesible con teclado, legible en móvil y en modo oscuro.

- **Entrar.** Usuario y clave.
- **Cola** (pantalla principal). Tabla de alertas de todos los clientes visibles: prioridad, cliente, servicio, WAF, hora, veces vista, con o sin regla, veredicto, asignada a. Filtros por cliente, estado y prioridad. Atajos: `j`/`k` para moverse, `Enter` para abrir.
- **Detalle.** Lo que ya enseña el panel local (evidencias, explicación, regla, avisos) más notas, historial, "me la quedo" y las acciones. El botón de crear en el WAF solo aparece si el servicio es de Cloudflare y lo tiene activado; en el resto, copiar y descargar la regla.
- **Clientes** (admin ve altas; el resto, solo salud). Ficha del cliente con sus servicios y el estado de cada uno. Asistente de alta en pasos: datos del cliente, conexión (tipo, dirección y secreto, con botón de probar), servicio (WAF, dominio o zona, rutas sensibles, ventana) y avisos del cliente.
- **Usuarios** (admin). Alta, rol, clientes y baja.
- **Auditoría.** Quién hizo qué y cuándo, filtrable por cliente.

### Criterios de aceptación del paquete 3

- Recorrido con Playwright en `--demo`: entrar como admin, dar de alta un cliente nuevo con un servicio de Akamai y otro de Cloudflare, entrar como analista, filtrar la cola, asignarse una alerta, añadir una nota, aprobar y salir. Sin errores en la consola del navegador y sin desbordes a 390 px de ancho.

## Paquete 4. Documentación y empaquetado

- README: sección "Modo SOC" con la puesta en marcha, la tabla de roles y qué WAF tienen escritura directa. `SECURITY.md`: modelo de amenazas del servidor. `CHANGELOG.md`: 0.3.0. `docs/soc.md`: operación (copias, retención, actualización, proxy inverso con TLS, límites conocidos).
- `compose.yaml` con el servicio `servidor` detrás de un proxy de ejemplo. Versión 0.3.0.

## Lo que queda fuera a propósito

- Escritura directa en AWS, Azure, Akamai y F5.
- Inicio de sesión único (SAML u OIDC). El servidor puede ir detrás de un proxy que lo haga, pero los usuarios siguen siendo los de Centinela.
- Alta disponibilidad. Es un proceso con SQLite: sirve para un SOC, no para varios nodos.
- Excluir de la línea base el tráfico de las alertas sin regla (limitación ya documentada).

## Revisión final

Cuatro revisores independientes que no han visto el desarrollo: seguridad de aplicaciones, operación de SOC, calidad de código y diseño e interacción. Cada uno entrega hallazgos con gravedad y forma de reproducirlos. Se corrige todo lo grave antes de dar la versión por buena.
