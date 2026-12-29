"""El LLM explica la alerta y puede vetar la regla. No la escribe ni decide que es segura.

Solo recibe números y etiquetas de listas cerradas. Los textos que controla el cliente
(ruta completa, User-Agent) no llegan nunca al modelo.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from centinela.errores import ConfigError, ServicioExternoError
from centinela.http import Cliente
from centinela.motor import Resultado

VEREDICTOS = ("ataque", "benigno", "duda")
ESQUEMA = {
    "type": "object",
    "properties": {"veredicto": {"type": "string", "enum": list(VEREDICTOS)}, "explicacion": {"type": "string"}},
    "required": ["veredicto", "explicacion"],
}
INSTRUCCIONES = (
    "Eres analista de un SOC. Recibes el resumen numérico de una ventana de tráfico web comparada con los días "
    "anteriores. Explica en dos o tres frases, en español, qué ha cambiado y por qué parece un ataque o no, citando "
    "solo cifras del resumen. Un cambio de volumen por sí solo no es un ataque: puede ser una campaña comercial o una "
    'versión nueva de una aplicación. Responde solo con JSON: {"veredicto":"ataque|benigno|duda","explicacion":"..."}'
)


@dataclass(frozen=True)
class Opinion:
    veredicto: str
    explicacion: str


def resumen(res: Resultado) -> dict[str, Any]:
    """Lo único que ve el modelo."""
    cambios, huellas = [], 0
    for s in res.saltos[:8]:
        valor = s.valor
        if s.campo == "ja4":
            huellas += 1
            valor = f"huella_{huellas}"
        cambios.append({
            "campo": s.campo, "valor": valor,
            "antes_pct": round(100 * s.antes, 2), "ahora_pct": round(100 * s.ahora, 1)})  # fmt: skip
    return {"cambios": cambios, "senales": [k for k, v in res.senales.items() if v], "medidas": res.medidas}


def interpreta(texto: str) -> Opinion:
    """Valida la respuesta. Lo que devuelve un modelo tampoco es de fiar."""
    ini, fin = texto.find("{"), texto.rfind("}")
    try:
        datos = json.loads(texto[ini : fin + 1])
        veredicto, explicacion = datos["veredicto"], datos["explicacion"]
    except (ValueError, KeyError, TypeError) as e:
        raise ServicioExternoError("el modelo no ha devuelto el JSON pedido") from e
    if veredicto not in VEREDICTOS or not isinstance(explicacion, str) or not explicacion.strip():
        raise ServicioExternoError("el modelo ha devuelto un veredicto no válido")
    limpia = re.sub(r"https?://\S+", "", explicacion)
    limpia = re.sub(r"[\x00-\x1f\x7f<>\[\]`*_|]+", " ", limpia)
    return Opinion(veredicto, re.sub(r"\s+", " ", limpia).strip()[:600])


class LLM:
    def __init__(self, cfg: Mapping[str, Any], entorno: Mapping[str, str]):
        self.tipo, self.modelo = cfg.get("tipo"), str(cfg.get("modelo", ""))
        urls = {"ollama": "http://127.0.0.1:11434", "anthropic": "https://api.anthropic.com", "openai": None}
        if self.tipo not in urls:
            raise ConfigError(f"LLM desconocido: {self.tipo}. Opciones: {', '.join(urls)}")
        url = cfg.get("url") or urls[self.tipo]
        if not self.modelo or not url:
            raise ConfigError("el LLM necesita modelo y, si es de tipo openai, también url")
        cab: dict[str, str] = {}
        if cfg.get("secreto_env"):
            clave = entorno.get(str(cfg["secreto_env"]), "")
            if not clave:
                raise ConfigError(f"falta la variable de entorno {cfg['secreto_env']}")
            cab = {"x-api-key": clave} if self.tipo == "anthropic" else {"Authorization": f"Bearer {clave}"}
        elif self.tipo == "anthropic":
            raise ConfigError("el LLM de tipo anthropic necesita secreto_env")
        if self.tipo == "anthropic":
            cab["anthropic-version"] = "2023-06-01"
        self.http = Cliente(
            str(url), cab, ca=cfg.get("ca"), permitir_http=bool(cfg.get("permitir_http")),
            espera=float(cfg.get("espera", 120)), intentos=2,
        )  # fmt: skip

    def opina(self, res: Resultado) -> Opinion:
        entrada = json.dumps(resumen(res), ensure_ascii=False)
        try:
            if self.tipo == "ollama":
                r = self.http.json("POST", "/api/chat", {
                    "model": self.modelo, "stream": False, "think": False, "format": ESQUEMA,
                    "options": {"temperature": 0, "num_predict": 400},
                    "messages": [{"role": "system", "content": INSTRUCCIONES}, {"role": "user", "content": entrada}],
                })  # fmt: skip
                texto = r["message"]["content"]
            elif self.tipo == "anthropic":
                r = self.http.json("POST", "/v1/messages", {
                    "model": self.modelo, "max_tokens": 2_000, "system": INSTRUCCIONES,
                    "messages": [{"role": "user", "content": entrada}],
                })  # fmt: skip
                texto = "".join(b.get("text", "") for b in r["content"] if b.get("type") == "text")
            else:
                r = self.http.json("POST", "/chat/completions", {
                    "model": self.modelo, "response_format": {"type": "json_object"},
                    "messages": [{"role": "system", "content": INSTRUCCIONES}, {"role": "user", "content": entrada}],
                })  # fmt: skip
                texto = r["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError, AttributeError) as e:
            raise ServicioExternoError("respuesta inesperada del LLM") from e
        return interpreta(str(texto))
