FROM python:3.12-slim

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY tracekeel ./tracekeel

RUN pip install --no-cache-dir --no-deps . \
    && useradd --create-home --shell /usr/sbin/nologin appuser

USER appuser
ENTRYPOINT ["python3", "-m", "tracekeel.cli", "mcp"]
