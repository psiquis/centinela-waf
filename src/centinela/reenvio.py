"""Copia de la auditoría a un SIEM, por syslog o por webhook firmado, según ``[auditoria]``.

Va por orden y con un cursor en la base: lo que no se puede entregar se reintenta en la pasada
siguiente desde donde se quedó. La primera vez se envía todo lo que haya guardado.
"""

from __future__ import annotations

import json
import socket
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

from centinela.almacen import Almacen
from centinela.avisos import Remoto
from centinela.errores import ServicioExternoError
from centinela.http import Red

LOTE = 200
PRIORIDAD = 13 * 8 + 6  # facility «log audit», severidad informativa
_TABLAS = ("auditoria_admin", "auditoria")


def _evento(tabla: str, fila: Mapping[str, Any]) -> dict[str, Any]:
    comun = {"id": fila["id"], "fecha": fila["fecha"], "accion": fila["accion"]}
    if tabla == "auditoria_admin":
        return {
            "tipo": "administracion", **comun, "usuario": fila["usuario"], "objeto": fila["objeto"],
            "detalle": fila["detalle"],
        }  # fmt: skip
    return {
        "tipo": "decision", **comun, "usuario": fila["persona"], "propuesta": fila["propuesta"],
        "cliente": fila["cliente"], "servicio": fila["servicio"], "motivo": fila["motivo"],
    }  # fmt: skip


def mensaje_syslog(evento: Mapping[str, Any], equipo: str) -> bytes:
    """RFC 5424, con el evento en JSON como mensaje. El JSON no deja saltos de línea."""
    cuando = datetime.fromtimestamp(evento["fecha"], UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    texto = json.dumps(dict(evento), ensure_ascii=False)
    return f"<{PRIORIDAD}>1 {cuando} {equipo or '-'} centinela - auditoria - {texto}".encode("utf-8", "replace")


class Reenvio:
    def __init__(self, cfg: Mapping[str, Any], entorno: Mapping[str, str], red: Red | None = None):
        self.syslog = urlsplit(str(cfg["syslog"])) if cfg.get("syslog") else None
        self.webhook = None
        if cfg.get("webhook_env"):
            canal = {"tipo": "webhook", "url_env": cfg["webhook_env"], "firma_env": cfg.get("firma_env"),
                     "ca": cfg.get("ca"), "permitir_http": cfg.get("permitir_http")}  # fmt: skip
            self.webhook = Remoto(canal, entorno, red)

    def _entrega(self, eventos: list[dict[str, Any]]) -> None:
        if self.syslog and self.syslog.hostname and self.syslog.port:
            destino, equipo = (self.syslog.hostname, self.syslog.port), socket.gethostname()
            try:
                if self.syslog.scheme == "udp":
                    familia, tipo, proto, _, direccion = socket.getaddrinfo(*destino, type=socket.SOCK_DGRAM)[0]
                    with socket.socket(familia, tipo, proto) as s:
                        for e in eventos:
                            s.sendto(mensaje_syslog(e, equipo)[:8_000], direccion)
                else:
                    with socket.create_connection(destino, timeout=10) as s:
                        for e in eventos:
                            m = mensaje_syslog(e, equipo)
                            s.sendall(f"{len(m)} ".encode() + m)  # RFC 6587: cada mensaje con su longitud
            except OSError as e:
                raise ServicioExternoError(f"no se puede enviar la auditoría por syslog: {e}") from e
        if self.webhook:
            self.webhook.publica({"eventos": eventos})

    def envia(self, bd: Almacen) -> int:
        """Entrega lo nuevo. Devuelve cuántos eventos han salido."""
        total = 0
        for tabla in _TABLAS:
            clave = f"reenvio_{tabla}"
            while filas := bd.sin_reenviar(tabla, int(bd.ajuste(clave) or 0), LOTE):
                self._entrega([_evento(tabla, f) for f in filas])
                bd.pon_ajuste(clave, str(filas[-1]["id"]))
                total += len(filas)
                if len(filas) < LOTE:
                    break
        return total
