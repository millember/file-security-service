FROM python:3.12.14-alpine3.24 AS builder

ENV POETRY_NO_INTERACTION=1 \
    POETRY_VIRTUALENVS_IN_PROJECT=true \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN pip install --no-cache-dir poetry

WORKDIR /app
COPY pyproject.toml poetry.lock ./
RUN poetry install --only main --no-root

COPY file_security ./file_security
COPY alembic.ini ./
COPY migrations ./migrations
RUN poetry install --only main


FROM python:3.12.14-alpine3.24 AS runtime

ENV PATH="/app/.venv/bin:${PATH}" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN apk upgrade --no-cache \
    && addgroup -S app \
    && adduser -S -G app -u 10001 app

WORKDIR /app
COPY --from=builder --chown=app:app /app /app
RUN rm -rf \
    /usr/local/lib/python3.12/ensurepip \
    /usr/local/lib/python3.12/site-packages/pip* \
    /app/.venv/lib/python3.12/site-packages/pip*

USER app
EXPOSE 8001

CMD ["uvicorn", "file_security.main:app", "--host", "0.0.0.0", "--port", "8001"]
