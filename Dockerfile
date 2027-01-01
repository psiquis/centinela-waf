# pinned version: bump it on purpose, after testing, not because the tag moved
FROM python:3.13.18-slim-trixie AS build
WORKDIR /src
COPY pyproject.toml constraints.txt README.md LICENSE ./
COPY LICENSES ./LICENSES
COPY src ./src
RUN pip install --no-cache-dir --prefix=/installed -c constraints.txt .

FROM python:3.13.18-slim-trixie
RUN useradd --system --uid 10001 --no-create-home oaw \
    && install -d -o oaw -g oaw -m 0700 /var/lib/oaw
COPY --from=build /installed /usr/local
LABEL org.opencontainers.image.title="Open Autonomous WAF" \
    org.opencontainers.image.description="The open-source Autonomous WAF for any WAF and any SIEM, with a human in the loop" \
    org.opencontainers.image.source="https://github.com/psiquis/open-autonomous-waf" \
    org.opencontainers.image.licenses="Apache-2.0"
ENV PYTHONUNBUFFERED=1 LANG=C.UTF-8 PYTHONUTF8=1 OAW_CONFIG=/etc/oaw/oaw.toml \
    OAW_DATABASE=/var/lib/oaw/oaw.db
USER oaw
VOLUME /var/lib/oaw
# liveness only: the process is up and advancing. Whether each service is watched, behind or failing is the
# business of monitoring ("oaw health", GET /api/health), not a reason to call the container unhealthy
HEALTHCHECK --interval=1m --timeout=20s --start-period=2m --retries=3 CMD ["oaw", "health", "--live"]
ENTRYPOINT ["oaw"]
CMD ["--log-json", "run", "--loop"]
