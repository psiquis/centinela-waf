# Prototype of the article

> Historical material. The code and file names in this folder are in Spanish and are kept as they were used; only this page is translated.

The code as it was used to obtain the figures published in ciberseguridad.blog. It is kept so they can be checked. **For actual use there is the `centinela` package, at the root.**

    pip install numpy pandas
    python3 evalua.py 900000 60              # scenarios and ablations, about 3 minutes
    python3 estres.py                        # slow attacks and poisoned baseline
    python3 casos.py && python3 jurado.py    # local Ollama model

- `res_*_900000.csv` and `estres_*.csv` are the quoted results.
- The LLM test of the article used 32 queries with raw logs and 42 with a numeric summary. `casos.py` generates a smaller equivalent set, so the counts do not come out identical.
- The original compiler is missing on purpose: it translated the path with a meaning different from the one that had been tested. It is fixed in the package.
