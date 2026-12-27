FROM ghcr.io/astral-sh/uv:python3.13-trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends git npm && rm -rf /var/lib/apt/lists/* \
 && useradd --create-home app
WORKDIR /app
COPY pyproject.toml uv.lock README.md ./
COPY vuln_triage vuln_triage
RUN uv sync --frozen --no-dev
USER app
RUN git config --global --add safe.directory '*'
ENTRYPOINT ["/app/.venv/bin/vuln-triage"]
