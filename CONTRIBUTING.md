# Colaborar

    python3 -m venv .venv && . .venv/bin/activate
    pip install --upgrade "pip>=25.1" && pip install -e . --group dev
    ruff check . && ruff format . && mypy && pytest

Lo que más ayuda ahora mismo:

- Resultados con tráfico real, sobre todo cuando se equivoca. Anonimiza antes de compartir nada.
- Reglas validadas en la consola de cada WAF.
- Conectores nuevos. Una fuente es una clase con un método `lee(desde, hasta)` que entrega la ventana completa o lanza `FuenteError`.

Si cambias un umbral o una señal, incluye la salida de `centinela evaluar` antes y después.
