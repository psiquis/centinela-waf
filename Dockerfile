# pinned version: bump it on purpose, after testing, not because the tag moved
FROM python:3.13.16-slim-trixie AS build
WORKDIR /src
COPY pyproject.toml constraints.txt README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir --prefix=/installed -c constraints.txt .

FROM python:3.13.16-slim-trixie
RUN useradd --system --uid 10001 --no-create-home centinela \
    && install -d -o centinela -g centinela -m 0700 /var/lib/centinela
COPY --from=build /installed /usr/local
LABEL org.opencontainers.image.title="Open Autonomous WAF" \
    org.opencontainers.image.description="The open-source Autonomous WAF for any WAF and any SIEM, with a human in the loop" \
    org.opencontainers.image.source="https://github.com/psiquis/open-autonomous-waf" \
    org.opencontainers.image.licenses="Apache-2.0"
ENV PYTHONUNBUFFERED=1 CENTINELA_CONFIG=/etc/centinela/centinela.toml \
    CENTINELA_DATABASE=/var/lib/centinela/centinela.db
USER centinela
VOLUME /var/lib/centinela
HEALTHCHECK --interval=5m --timeout=30s --start-period=30m CMD ["oaw", "health"]
ENTRYPOINT ["oaw"]
CMD ["--log-json", "run", "--loop"]
