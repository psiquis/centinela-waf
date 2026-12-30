"""Recorrido del panel SOC en un navegador real. No lo ejecuta pytest.

Uso, desde la raíz del repositorio (necesita Playwright para Python y Chromium):

    .venv/bin/centinela servidor --demo --escucha 127.0.0.1:8791 > /tmp/soc/servidor.log 2>&1 &
    python3 tests/recorrido_soc.py /tmp/soc/servidor.log /tmp/soc

El primer argumento es la salida del servidor, de donde salen la dirección y las claves; el segundo,
la carpeta de las capturas. Necesita un servidor recién arrancado. Falla si el navegador registra un
error o una violación de CSP, si hay una respuesta de error no prevista o si algo desborda a 390 px.
"""

from __future__ import annotations

import re
import sys
import tempfile
import time
from pathlib import Path

from playwright.sync_api import Page, expect, sync_playwright

ANCHO, ESTRECHO = {"width": 1440, "height": 900}, {"width": 390, "height": 844}
ERRORES: list[str] = []
RESPUESTAS: list[tuple[int, str]] = []
ANCHOS: list[tuple[str, int]] = []
TEMPORAL = Path(tempfile.gettempdir()) / "soc"
SALIDA = Path(sys.argv[2]) if len(sys.argv) > 2 else TEMPORAL


def lee_servidor(fichero: str) -> tuple[str, dict[str, str]]:
    for _ in range(100):
        texto = Path(fichero).read_text()
        claves = dict(re.findall(r"^\s+(admin|ana|lucia)\s+(\S+)", texto, re.M))
        if len(claves) == 3:
            return re.search(r"http://\S+", texto)[0].rstrip("/"), claves
        time.sleep(0.2)
    raise SystemExit("el servidor no ha escrito las claves")


def captura(p: Page, nombre: str, *, oscuro: bool = False) -> None:
    """A 1440 y a 390 px. Falla si hay un error a la vista y apunta el ancho a 390."""
    error = p.locator("#mensajes .mensaje.mal")
    assert not error.count(), f"{nombre}: error a la vista: {error.all_inner_texts()}"
    for esquema in ("light", "dark") if oscuro else ("light",):
        p.emulate_media(color_scheme=esquema)
        sufijo = "-oscuro" if esquema == "dark" else ""
        for medida in (ANCHO, ESTRECHO):
            p.set_viewport_size(medida)
            p.wait_for_timeout(150)
            if medida is ESTRECHO:
                ancho = p.evaluate("document.documentElement.scrollWidth")
                ANCHOS.append((nombre + sufijo, ancho))
            p.screenshot(path=SALIDA / f"{nombre}-{medida['width']}{sufijo}.png", full_page=True)
    p.emulate_media(color_scheme="light")
    p.set_viewport_size(ANCHO)


def entra(p: Page, usuario: str, clave: str) -> None:
    expect(p.get_by_label("Usuario")).to_be_focused()
    p.get_by_label("Usuario").fill(usuario)
    p.get_by_label("Clave").fill(clave)
    p.get_by_label("Clave").press("Enter")
    expect(p.get_by_role("heading", name="Cola de alertas")).to_be_visible()


def sale(p: Page) -> None:
    p.get_by_role("button", name="Salir").click()
    expect(p.get_by_role("heading", name="Entrar")).to_be_visible()


def ve(p: Page, pantalla: str) -> None:
    p.get_by_role("navigation").get_by_role("link", name=pantalla).click()
    # hasta que no llega la pantalla nueva sigue a la vista la anterior, con sus propios filtros
    titulo = "Cola de alertas" if pantalla == "Cola" else pantalla
    expect(p.get_by_role("heading", level=1, name=titulo, exact=True)).to_be_visible()


def sin_errores(p: Page) -> None:
    expect(p.locator("#mensajes .mensaje.mal")).to_have_count(0)


def mensaje(p: Page, texto: str) -> None:
    expect(p.locator("#mensajes")).to_contain_text(texto)


def espera_alertas(p: Page) -> None:
    fin = time.time() + 180
    while time.time() < fin:
        clientes = set(p.locator("#cola tbody td[data-t=Cliente]").all_inner_texts())
        if {"ACME", "Globex"} <= clientes and p.locator("#cola tbody tr", has_text="tienda.example").count():
            return
        ve(p, "Clientes")
        p.wait_for_timeout(2000)
        ve(p, "Cola")
        p.wait_for_selector("#f-estado")
    raise AssertionError("no han llegado las alertas de la demo")


def administra(p: Page, claves: dict[str, str]) -> str:
    entra(p, "admin", claves["admin"])
    espera_alertas(p)

    ve(p, "Clientes")
    expect(p.get_by_role("heading", name="Globex")).to_be_visible()
    captura(p, "03-clientes")
    p.get_by_role("button", name="Dar de alta un cliente").click()
    p.get_by_label("Nombre del cliente").fill("Initech Ibérica")
    expect(p.get_by_label("Identificador")).to_have_value("initech-iberica")
    p.get_by_label("Identificador").fill("initech")
    p.get_by_label("Contacto").fill("soc@initech.example")
    captura(p, "04-cliente-alta")
    p.get_by_role("button", name="Dar de alta el cliente").click()
    mensaje(p, "Siguiente paso")
    captura(p, "05-ficha-vacia")

    for ident, tipo, secreto in (("cloudflare", "cloudflare", "demo"), ("siem", "splunk", "token-de-prueba")):
        p.get_by_role("button", name="Añadir una conexión").click()
        p.get_by_label("Identificador de la conexión").fill(ident)
        p.get_by_label("Tipo").select_option(tipo)
        if tipo == "splunk":
            p.get_by_label("Dirección (URL)").fill("https://siem.ejemplo.invalid:8089")
        p.get_by_label("Token de API" if tipo == "cloudflare" else "Token", exact=True).fill(secreto)
        p.get_by_role("button", name="Añadir conexión", exact=True).click()
        mensaje(p, f"Conexión {ident} añadida")
    p.get_by_role("button", name="Probar la conexión cloudflare").click()
    expect(p.get_by_text("Conexión correcta")).to_be_visible()

    # editar sin volver a escribir el secreto, porque el destino no cambia
    p.get_by_role("button", name="Editar cloudflare").click()
    p.get_by_role("button", name="Guardar conexión").click()
    mensaje(p, "Conexión cloudflare guardada")

    # Akamai, con los logs en Splunk
    p.get_by_role("button", name="Añadir un servicio").click()
    p.get_by_label("Identificador del servicio").fill("portal")
    p.get_by_label("WAF", exact=True).select_option("akamai")
    p.get_by_label("Conexión de donde salen los logs").select_option("siem")
    p.get_by_label("Dominio", exact=True).fill("portal.initech.example")
    p.get_by_label("Índice", exact=True).fill("waf")
    expect(p.get_by_label("Consulta")).to_have_value(re.compile('index=waf reqHost="portal.initech.example"'))
    expect(p.get_by_text("Sin verificar contra el producto")).to_be_visible()
    p.get_by_label("Formato de los campos").select_option("cloudflare")
    expect(p.get_by_label("Consulta")).to_have_value(re.compile('index=waf ClientRequestHost="portal.initech.example"'))
    p.get_by_label("Rutas sensibles").fill("/login, /api/pago")
    p.get_by_label("Excepciones").fill("asn=64500 ruta=/api/salud")
    captura(p, "06-servicio-akamai")
    p.get_by_role("button", name="Añadir servicio").click()
    mensaje(p, "Servicio portal añadido")

    # Cloudflare, con la cuenta simulada
    p.get_by_role("button", name="Añadir un servicio").click()
    p.get_by_label("Identificador del servicio").fill("tienda")
    p.get_by_label("Conexión de donde salen los logs").select_option("cloudflare")
    p.get_by_role("button", name="Buscar dominios en Cloudflare").click()
    p.get_by_role("radio", name=re.compile("tienda.example")).check()
    p.get_by_label("Rutas sensibles").fill("/login")
    p.get_by_role("button", name="Probar lectura").click()
    expect(p.get_by_text("Lectura correcta")).to_be_visible()
    captura(p, "07-servicio-cloudflare")
    p.get_by_role("button", name="Añadir servicio").click()
    mensaje(p, "Servicio tienda añadido")

    p.get_by_role("checkbox", name="Avisar por Slack").check()
    slack = p.get_by_role("group", name="Slack")
    slack.get_by_label("Dirección del canal (URL)").fill("https://hooks.ejemplo.invalid/T0/secreto-del-gancho")
    p.get_by_role("button", name="Guardar avisos").click()
    mensaje(p, "Avisos guardados")
    # sin volver a escribir la dirección, se conserva
    p.get_by_role("button", name="Guardar avisos").click()
    mensaje(p, "Avisos guardados")
    assert "secreto-del-gancho" not in p.content() and "token-de-prueba" not in p.content()

    p.get_by_role("button", name="Editar portal").click()
    expect(p.get_by_label("Excepciones")).to_have_value("asn=64500 ruta=/api/salud")
    p.get_by_label("Cada cuánto se analiza").select_option("15")
    p.get_by_role("button", name="Guardar servicio").click()
    mensaje(p, "Servicio portal guardado")
    p.wait_for_timeout(3000)
    p.get_by_role("button", name="Actualizar").click()
    captura(p, "08-ficha-completa")
    p.get_by_role("button", name="Dar de baja el servicio portal").click()
    captura(p, "09-confirmar-baja")
    p.get_by_role("button", name="Dar de baja", exact=True).click()
    mensaje(p, "dado de baja")
    p.get_by_role("button", name="Reactivar el servicio portal").click()
    mensaje(p, "reactivado")

    p.get_by_role("button", name="Actores conocidos de tienda").click()
    zona = p.get_by_role("region", name="Actores conocidos de tienda")
    zona.get_by_label("Red (ASN)").fill("64600")
    zona.get_by_label("Quién es").fill("Integración de facturación")
    zona.get_by_role("button", name="Añadir actor").click()
    mensaje(p, "Actor apuntado")
    captura(p, "09b-actores")
    zona.get_by_role("button", name="Quitar").click()
    expect(zona).to_contain_text("Ninguno")
    p.get_by_role("button", name="Despliegues de tienda").click()
    zona = p.get_by_role("region", name="Despliegues de tienda")
    zona.get_by_label("Qué se despliega").fill("Versión nueva de la app")
    zona.get_by_role("button", name="Anunciar despliegue").click()
    mensaje(p, "Despliegue apuntado")
    zona.get_by_role("button", name="Quitar").click()
    expect(zona).to_contain_text("Ningún despliegue")

    ve(p, "Usuarios")
    p.get_by_role("button", name="Crear un usuario").click()
    p.get_by_label("Nombre de usuario").fill("marta")
    p.get_by_label("Clave inicial").fill("una clave inicial larga")
    p.get_by_role("checkbox", name="Initech Ibérica").check()
    captura(p, "10-usuario-alta")
    p.get_by_role("button", name="Crear usuario", exact=True).click()
    mensaje(p, "Usuario marta creado")
    p.get_by_role("button", name="Editar marta").click()
    p.get_by_label("Rol").select_option("lectura")
    captura(p, "11-usuarios")
    p.get_by_role("button", name="Guardar usuario").click()
    mensaje(p, "Usuario marta guardado")

    p.get_by_role("button", name="Dar de baja el usuario marta").click()
    p.get_by_role("button", name="Dar de baja", exact=True).click()
    mensaje(p, "dado de baja")
    p.get_by_role("button", name="Reactivar el usuario marta").click()
    mensaje(p, "reactivado")

    ve(p, "Resumen")
    expect(p.get_by_role("table", name="Alertas por cliente")).to_contain_text("ACME")
    captura(p, "11b-resumen")
    with p.expect_download() as bajada:
        p.get_by_role("link", name="Descargar el informe (CSV)").click()
    assert bajada.value.suggested_filename.endswith(".csv"), bajada.value.suggested_filename

    ve(p, "Auditoría")
    expect(p.get_by_role("table", name="Cambios de administración")).to_contain_text("marta")
    captura(p, "12-auditoria-admin")

    ve(p, "Cola")
    p.get_by_label("Cliente", exact=True).select_option("globex")
    expect(p.locator("#cola tbody tr").first).to_contain_text("Globex")
    p.locator("#cola tbody th a").first.click()
    expect(p.get_by_role("heading", name="Decisión")).to_be_visible()
    expect(p.get_by_role("button", name="Aprobar y crear en el WAF")).to_have_count(0)
    captura(p, "13-detalle-aws")
    with p.expect_download() as bajada:
        p.get_by_role("button", name="Descargar como fichero").click()
    assert bajada.value.suggested_filename.endswith("-aws.json"), bajada.value.suggested_filename
    p.get_by_role("button", name="Copiar la regla").click()
    mensaje(p, "Regla copiada")
    ajena = p.url.split("#alerta/")[1]
    sale(p)
    return ajena


def analiza(p: Page, claves: dict[str, str]) -> str:
    entra(p, "ana", claves["ana"])
    expect(p.get_by_role("navigation").get_by_role("link", name="Usuarios")).to_have_count(0)
    p.get_by_label("Cliente", exact=True).select_option("acme")
    p.get_by_label("Prioridad").select_option("3")
    p.wait_for_timeout(500)
    captura(p, "14-cola-filtrada")
    sin_errores(p)
    p.get_by_label("Prioridad").select_option("")
    fila = p.locator("#cola tbody tr", has_text="tienda.example")
    expect(fila.first).to_be_visible()
    expect(p.locator("#cola tbody td[data-t=Cliente]").filter(has_text="Globex")).to_have_count(0)
    captura(p, "02-cola", oscuro=True)

    # la antigüedad de cada alerta y el buscador, que filtra sin pedir nada al servidor
    expect(p.locator("#cola [data-creada]").first).to_have_text(re.compile("^(ahora mismo|hace )"))
    total = p.locator("#cola tbody tr").count()
    p.get_by_label("Buscar dominio o cliente").fill("TIENDA")
    expect(p.locator("#cola tbody tr:visible").first).to_contain_text("tienda.example")
    for texto in p.locator("#cola tbody tr:visible").all_inner_texts():
        assert "tienda.example" in texto, texto
    p.get_by_label("Buscar dominio o cliente").fill("no-hay-nada")
    expect(p.get_by_text("coincide con la búsqueda")).to_be_visible()
    expect(p.locator("#cola tbody tr:visible")).to_have_count(0)
    p.get_by_label("Buscar dominio o cliente").fill("")
    expect(p.locator("#cola tbody tr:visible")).to_have_count(total)

    # el teclado: j y k mueven la selección, Enter abre
    p.locator("h1").click()
    p.keyboard.press("j")
    p.keyboard.press("k")
    elegida = p.locator("#cola tr.elegida")
    expect(elegida).to_have_count(1)
    primera = elegida.get_attribute("data-id")
    expect(p).to_have_title(re.compile(r"^\(\d+\) Cola"))
    # el refresco no pierde la fila elegida ni repinta si nada ha cambiado
    p.evaluate("document.querySelector('#cola tbody tr').dataset.marca = '1'")
    p.wait_for_timeout(16_000)
    assert p.locator("#cola tr.elegida").get_attribute("data-id") == primera
    expect(p.locator("#cola tr[data-marca]")).to_have_count(1)
    p.keyboard.press("Enter")
    expect(p.get_by_role("heading", name="Decisión")).to_be_visible()
    p.get_by_role("link", name="Volver a la cola").click()
    expect(p.locator(f"#cola tr[data-id='{primera}'] a")).to_be_focused()

    fila.first.locator("a").click()
    pid = p.url.split("#alerta/")[1]
    otro_en_paralelo(p, claves, pid)
    p.get_by_role("button", name="Me la quedo").click()
    mensaje(p, "Alerta asignada a ana")
    p.get_by_label("Nota nueva").fill("Reviso con el cliente <b>antes</b> de cerrar.")
    p.get_by_role("button", name="Añadir nota").click()
    mensaje(p, "Nota añadida")
    expect(p.get_by_text("<b>antes</b>")).to_be_visible()
    p.get_by_label("Motivo").fill("Escáner evidente.")
    captura(p, "15-detalle-cloudflare", oscuro=True)
    p.get_by_role("button", name="Aprobar y crear en el WAF").click()
    expect(p.get_by_role("dialog")).to_be_visible()
    p.screenshot(path=SALIDA / "16-confirmar-crear-1440.png")
    p.get_by_role("button", name="Cancelar").click()
    p.get_by_role("button", name="Aprobar y crear en el WAF").click()
    p.get_by_role("button", name="Crear la regla").click()
    mensaje(p, "Regla creada en el WAF")
    captura(p, "17-detalle-aprobada")

    ve(p, "Cola")
    p.get_by_label("Estado").select_option("pendiente")
    p.wait_for_timeout(500)
    if p.locator("#cola tbody tr").count():
        p.locator("#cola tbody th a").first.click()
        p.get_by_role("button", name="Es tráfico legítimo").click()
        expect(p.get_by_role("dialog")).to_be_visible()
        p.get_by_role("button", name="Cerrar como legítimo").click()  # sin motivo no se envía
        expect(p.get_by_role("dialog")).to_be_visible()
        p.get_by_role("dialog").get_by_label("Motivo").fill("Es la copia nocturna del cliente.")
        captura_dialogo = SALIDA / "18-confirmar-cierre-390.png"
        p.set_viewport_size(ESTRECHO)
        p.screenshot(path=captura_dialogo)
        p.set_viewport_size(ANCHO)
        p.get_by_role("button", name="Cerrar como legítimo").click()
        mensaje(p, "cerrada como tráfico legítimo")
    ve(p, "Cola")
    p.get_by_label("Estado").select_option("caducada")
    expect(p.get_by_text("Ninguna alerta con estos filtros")).to_be_visible()
    captura(p, "19-cola-vacia")
    ve(p, "Auditoría")
    expect(p.get_by_role("heading", name="Cambios de administración")).to_have_count(0)
    captura(p, "20-auditoria-analista")
    p.get_by_role("link", name="Cambiar mi clave").click()
    p.get_by_label("Clave actual").fill("no es la clave de ana")
    p.get_by_label("Clave nueva", exact=True).fill("la nueva clave de ana")
    p.get_by_label("Repite la clave nueva").fill("la nueva clave de ana")
    p.get_by_role("button", name="Cambiar la clave").click()
    mensaje(p, "clave actual no es correcta")
    p.get_by_label("Clave actual").fill(claves["ana"])
    p.get_by_role("button", name="Cambiar la clave").click()
    mensaje(p, "Clave cambiada")
    captura(p, "21-mi-clave")
    sale(p)
    return pid


def otro_en_paralelo(p: Page, claves: dict[str, str], pid: str) -> None:
    """El administrador asigna y anota la alerta mientras la analista escribe: se avisa y no se borra nada."""
    p.get_by_label("Motivo").fill("a medio escribir")
    p.get_by_label("Nota nueva").fill("borrador de nota")
    p.get_by_label("Nota nueva").focus()
    base = p.url.split("#")[0]
    otro = p.context.browser.new_context()
    cab = {"X-Centinela": "1"}
    assert otro.request.post(base + "api/entrar", data={"usuario": "admin", "clave": claves["admin"]}, headers=cab).ok
    assert otro.request.post(base + f"api/propuesta/{pid}/asigna", data={"usuario": "admin"}, headers=cab).ok
    expect(p.locator("#mensajes")).to_contain_text("admin ha asignado esta alerta a admin", timeout=25_000)
    expect(p.get_by_label("Motivo")).to_have_value("a medio escribir")
    expect(p.get_by_label("Nota nueva")).to_have_value("borrador de nota")
    expect(p.get_by_label("Nota nueva")).to_be_focused()
    otro.close()


def consulta(p: Page, claves: dict[str, str], de_acme: str) -> None:
    entra(p, "lucia", claves["lucia"])
    p.get_by_label("Estado").select_option("")
    p.wait_for_timeout(500)
    assert set(p.locator("#cola tbody td[data-t=Cliente]").all_inner_texts()) == {"Globex"}
    p.locator("#cola tbody th a").first.click()
    expect(p.get_by_text("solo lectura en este cliente")).to_be_visible()
    for nombre in (
        "Aprobar",
        "Es tráfico legítimo",
        "gestionado fuera",
        "actor conocido",
        "Me la quedo",
        "Añadir nota",
    ):
        expect(p.get_by_role("button", name=re.compile(nombre))).to_have_count(0)
    captura(p, "22-detalle-lectura")
    p.evaluate("id => { location.hash = 'alerta/' + id }", de_acme)
    expect(p.get_by_text("No existe o no tienes acceso")).to_be_visible()
    ve(p, "Clientes")
    expect(p.get_by_role("heading", name="Globex")).to_be_visible()
    expect(p.get_by_role("heading", name="ACME")).to_have_count(0)
    expect(p.get_by_role("button", name="Dar de alta un cliente")).to_have_count(0)
    captura(p, "23-clientes-lectura")
    p.get_by_role("link", name="Abrir Globex").click()
    expect(p.get_by_role("heading", name="Servicios")).to_be_visible()
    captura(p, "24-ficha-lectura")
    # la sesión se cierra por debajo: cualquier 401 devuelve a la entrada
    p.context.clear_cookies()
    p.get_by_role("navigation").get_by_role("link", name="Cola").click()
    expect(p.get_by_text("La sesión ha terminado")).to_be_visible()


def main() -> None:
    base, claves = lee_servidor(sys.argv[1] if len(sys.argv) > 1 else str(TEMPORAL / "servidor.log"))
    SALIDA.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as pw:
        navegador = pw.chromium.launch()
        contexto = navegador.new_context(viewport=ANCHO, locale="es-ES", accept_downloads=True)
        contexto.grant_permissions(["clipboard-read", "clipboard-write"], origin=base)
        contexto.add_init_script(
            "document.addEventListener('securitypolicyviolation',"
            " e => console.error('CSP: ' + e.violatedDirective + ' ' + e.sourceFile + ':' + e.lineNumber))"
        )
        p = contexto.new_page()
        p.set_default_timeout(20_000)
        # los códigos de error del servidor se comprueban aparte: el navegador los anota como «Failed to load»
        p.on("console", lambda m: m.type in ("error", "warning") and not m.text.startswith("Failed to load resource")
             and ERRORES.append(m.text))  # fmt: skip
        p.on("pageerror", lambda e: ERRORES.append(str(e)))
        p.on("response", lambda r: r.status >= 400 and RESPUESTAS.append((r.status, r.url.removeprefix(base))))
        try:
            p.goto(base + "/")
            expect(p.get_by_role("heading", name="Entrar")).to_be_visible()
            captura(p, "01-entrar")
            p.get_by_label("Usuario").fill("admin")
            p.get_by_label("Clave").fill("no es esta clave")
            p.get_by_label("Clave").press("Enter")
            expect(p.get_by_text("Usuario o clave incorrectos.")).to_be_visible()
            p.get_by_label("Usuario").focus()
            globex = administra(p, claves)
            acme = analiza(p, claves)
            assert globex != acme
            consulta(p, claves, acme)
        except BaseException:
            p.screenshot(path=SALIDA / "fallo.png", full_page=True)
            raise
        finally:
            print("errores de consola:", ERRORES or "ninguno")
            print("respuestas >= 400:", RESPUESTAS)
            navegador.close()

    previstas = {(401, "/api/sesion"), (401, "/api/entrar"), (422, "/api/mi-clave"), (404, f"/api/propuesta/{acme}")}
    raras = [r for r in RESPUESTAS if r not in previstas]
    anchos = [a for a in ANCHOS if a[1] > ESTRECHO["width"]]
    print("desbordes a 390 px:", anchos or "ninguno", f"({len(ANCHOS)} pantallas medidas)")
    assert not ERRORES and not raras and not anchos, (ERRORES, raras, anchos)
    print("recorrido correcto")


if __name__ == "__main__":
    main()
