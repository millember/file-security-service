FROM python:3.12.13-slim

ENV POETRY_HOME=/opt/poetry \
    POETRY_VERTUALENVS_CREATE=false \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFED=1

RUN pip install --no-cache-dir poetry
Run useradd --create-home --uid 10001 app

WORKDIR /app
COPY pyproject.toml poetry.lock ./
RUN poetry install --only main --no-root

COPY file_security ./file_security
RUN poetry install --only main \
    && chown -R app:app /app

CMD ["uvicorn", "file_security.main:app", "--host", "0.0.0.0", "--port", "8001"]
