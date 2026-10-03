FROM python:3.12.13-slim

ENV POETRY_HOME=/opt/poetry \
    POETRY_VIRTUALENVS_CREATE=false \
    POETRY_NO_INTERACTION=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN pip install --no-cache-dir poetry
RUN useradd --create-home --uid 10001 app

WORKDIR /app
COPY pyproject.toml poetry.lock ./
RUN poetry install --only main --no-root

COPY file_security ./file_security
COPY alembic.ini ./
COPY migrations ./migrations
RUN poetry install --only main \
    && chown -R app:app /app

USER app
EXPOSE 8001

CMD ["uvicorn", "file_security.main:app", "--host", "0.0.0.0", "--port", "8001"]
