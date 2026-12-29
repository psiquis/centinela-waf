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
    "additionalProperties": False,
}
INSTRUCCIONES = (
    "Eres analista de un SOC. Recibes el resumen numérico de una ventana de tráfico web comparada con los días "
    "anteriores. Explica en dos o tres frases, en español, qué ha cambiado y por qué parece un ataque o no, citando "
    "solo cifras del resumen. Un cambio de volumen por sí solo no es un ataque: puede ser una campaña comercial o una "
    'versión nueva de una aplicación. Responde solo con JSON: {"veredicto":"ataque|benigno|duda","explicacion":"..."}'
)


FISCAL = (
    "Eres el analista que defiende que este tráfico web es un ataque. Recibes un resumen numérico comparado con los "
    "días anteriores. Da los dos o tres argumentos más sólidos, en español, citando solo cifras del resumen. Si las "
    'cifras no lo sostienen, dilo. Responde solo con JSON: {"veredicto":"ataque|benigno|duda","explicacion":"..."}'
)
DEFENSA = (
    "Eres el analista que defiende que este tráfico web es legítimo. Recibes un resumen numérico comparado con los días "
    "anteriores. Busca la explicación inocente más probable (campaña, versión nueva de una app, buscador, proveedor, "
    "monitorización), en español, citando solo cifras del resumen. Si las cifras no la sostienen, dilo. "
    'Responde solo con JSON: {"veredicto":"ataque|benigno|duda","explicacion":"..."}'
)
JUEZ = (
    "Eres el responsable de un SOC. Recibes el resumen numérico de una ventana de tráfico web y dos opiniones opuestas "
    "de tus analistas. Las opiniones son argumentos, no hechos: comprueba cada cifra en el resumen. Decide y explica en "
    "dos o tres frases, en español, qué ha pasado y qué argumento pesa más. Un cambio de volumen por sí solo no es un "
    'ataque. Responde solo con JSON: {"veredicto":"ataque|benigno|duda","explicacion":"..."}'
)


@dataclass(frozen=True)
class Opinion:
    veredicto: str
    explicacion: str
    debate: tuple[tuple[str, str], ...] = ()  # quién lo dice y qué dice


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
    limpia = re.sub(r"\s+", " ", limpia).strip()
    if len(limpia) > 700:  # se corta en una frase entera, no a mitad de palabra
        corte = limpia.rfind(". ", 0, 700)
        limpia = limpia[: corte + 1] if corte > 0 else limpia[:700]
    return Opinion(veredicto, limpia)


URLS = {"ollama": "http://127.0.0.1:11434", "anthropic": "https://api.anthropic.com", "openai": ""}


class Modelo:
    """Una conexión con un modelo, sea local o por API."""

    def __init__(self, cfg: Mapping[str, Any], entorno: Mapping[str, str]):
        self.tipo, self.modelo = str(cfg.get("tipo", "")), str(cfg.get("modelo", ""))
        if self.tipo not in URLS:
            raise ConfigError(f"LLM desconocido: {self.tipo}. Opciones: {', '.join(URLS)}")
        url = cfg.get("url") or URLS[self.tipo]
        if not url:
            raise ConfigError("el LLM de tipo openai necesita url")
        self.esfuerzo = str(cfg.get("esfuerzo", ""))
        if self.esfuerzo not in ("", "low", "medium", "high"):
            raise ConfigError("llm.esfuerzo: opciones: low, medium, high")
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
            espera=float(cfg.get("espera", 180)), intentos=2,
        )  # fmt: skip

    def disponibles(self) -> list[str]:
        """Modelos que ofrece el servidor. Los de Ollama son los que tienes descargados."""
        try:
            if self.tipo == "ollama":
                return sorted(str(m["name"]) for m in self.http.json("GET", "/api/tags")["models"])
            ruta = "/v1/models?limit=100" if self.tipo == "anthropic" else "/models"
            return [str(m["id"]) for m in self.http.json("GET", ruta)["data"]]
        except (KeyError, TypeError) as e:
            raise ServicioExternoError("respuesta inesperada del servidor de modelos") from e

    def pregunta(self, papel: str, entrada: str) -> Opinion:
        try:
            if self.tipo == "ollama":
                r = self.http.json("POST", "/api/chat", {
                    "model": self.modelo, "stream": False, "think": False, "format": ESQUEMA,
                    "options": {"temperature": 0, "num_predict": 500},
                    "messages": [{"role": "system", "content": papel}, {"role": "user", "content": entrada}],
                })  # fmt: skip
                texto = r["message"]["content"]
            elif self.tipo == "anthropic":
                salida: dict[str, Any] = {"format": {"type": "json_schema", "schema": ESQUEMA}}
                if self.esfuerzo:
                    salida["effort"] = self.esfuerzo
                r = self.http.json("POST", "/v1/messages", {
                    "model": self.modelo, "max_tokens": 8_000, "system": papel, "output_config": salida,
                    "messages": [{"role": "user", "content": entrada}],
                })  # fmt: skip
                if r.get("stop_reason") in ("refusal", "max_tokens"):
                    raise ServicioExternoError(f"Claude no ha completado la respuesta ({r['stop_reason']})")
                texto = "".join(b.get("text", "") for b in r["content"] if b.get("type") == "text")
            else:
                r = self.http.json("POST", "/chat/completions", {
                    "model": self.modelo, "response_format": {"type": "json_object"},
                    "messages": [{"role": "system", "content": papel}, {"role": "user", "content": entrada}],
                })  # fmt: skip
                texto = r["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError, AttributeError) as e:
            raise ServicioExternoError("respuesta inesperada del LLM") from e
        return interpreta(str(texto))


class LLM:
    """Un modelo que opina o, con ``debate``, dos analistas enfrentados y un juez que decide.

    El juez puede ser otro modelo: por ejemplo, Qwen discute en local y Claude decide.
    """

    def __init__(self, cfg: Mapping[str, Any], entorno: Mapping[str, str]):
        self.analista = Modelo(cfg, entorno)
        self.juez = Modelo(cfg["juez"], entorno) if cfg.get("juez") else self.analista
        self.debate = bool(cfg.get("debate"))
        if not self.analista.modelo or not self.juez.modelo:
            raise ConfigError("al LLM le falta el modelo")

    def opina(self, res: Resultado) -> Opinion:
        return self.opina_resumen(resumen(res))

    def opina_resumen(self, datos: Mapping[str, Any]) -> Opinion:
        entrada = json.dumps(datos, ensure_ascii=False)
        if not self.debate:
            return self.juez.pregunta(INSTRUCCIONES, entrada)
        a, b = self.analista.pregunta(FISCAL, entrada), self.analista.pregunta(DEFENSA, entrada)
        caso = {"resumen": datos, "analista_1": a.explicacion, "analista_2": b.explicacion}
        fallo = self.juez.pregunta(JUEZ, json.dumps(caso, ensure_ascii=False))
        discusion = (("Defiende que es un ataque", a.explicacion), ("Defiende que es legítimo", b.explicacion))
        return Opinion(fallo.veredicto, fallo.explicacion, discusion)
