# Prototipo del artículo

El código tal como se usó para obtener las cifras publicadas en ciberseguridad.blog. Se conserva para poder comprobarlas. **Para usarlo de verdad está el paquete `centinela`, en la raíz.**

    pip install numpy pandas
    python3 evalua.py 900000 60              # escenarios y ablaciones, unos 3 minutos
    python3 estres.py                        # ataques lentos y línea base envenenada
    python3 casos.py && python3 jurado.py    # modelo local de Ollama

- `res_*_900000.csv` y `estres_*.csv` son los resultados citados.
- La prueba con LLM del artículo usó 32 consultas con logs en bruto y 42 con resumen numérico. `casos.py` genera un juego equivalente más pequeño, así que las cuentas no salen idénticas.
- Falta el compilador original a propósito: traducía la ruta con un significado distinto del que se había probado. Está corregido en el paquete.
