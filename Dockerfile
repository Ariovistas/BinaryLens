# BinaryLens: static PE/ELF inspection with a local web workbench.
# The image runs as a non-root user, keeps its workspace in /data and serves on port 8765.
# Publish the port to 127.0.0.1 only (see docker-compose.yml): the workbench has no login.

FROM python:3.12-slim AS build
WORKDIR /src
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir build && python -m build --wheel --outdir /dist

FROM python:3.12-slim
LABEL org.opencontainers.image.title="BinaryLens" \
      org.opencontainers.image.description="Evidence-first static inspection of PE and ELF executables" \
      org.opencontainers.image.licenses="Apache-2.0"
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 BINARYLENS_HOME=/data/workspace
COPY --from=build /dist/*.whl /tmp/
RUN pip install --no-cache-dir "$(ls /tmp/binarylens-*.whl)[web,pdf]" && rm -f /tmp/*.whl \
    && useradd --create-home --uid 10001 binarylens \
    && mkdir -p /data && chown binarylens:binarylens /data
USER binarylens
WORKDIR /data
VOLUME ["/data"]
EXPOSE 8765
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import json,urllib.request; r=urllib.request.urlopen('http://127.0.0.1:8765/healthz', timeout=4); raise SystemExit(0 if json.load(r)['ok'] else 1)"
# --allow-remote is needed because the server must listen on the container's interface;
# docker-compose.yml publishes it on the host's loopback address only.
CMD ["binarylens", "serve", "--host", "0.0.0.0", "--port", "8765", "--allow-remote"]
