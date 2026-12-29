FROM python:3.13-slim AS construye
WORKDIR /src
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir --prefix=/instalado .

FROM python:3.13-slim
RUN useradd --system --uid 10001 --no-create-home centinela \
    && install -d -o centinela -g centinela -m 0700 /var/lib/centinela
COPY --from=construye /instalado /usr/local
ENV PYTHONUNBUFFERED=1 CENTINELA_CONFIG=/etc/centinela/centinela.toml \
    CENTINELA_BASE_DATOS=/var/lib/centinela/centinela.db
USER centinela
VOLUME /var/lib/centinela
HEALTHCHECK --interval=5m --timeout=30s --start-period=30m CMD ["centinela", "salud"]
ENTRYPOINT ["centinela"]
CMD ["--log-json", "ejecutar", "--bucle"]
