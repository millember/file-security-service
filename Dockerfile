FROM python:3.12.13-alpine3.23

ENV POETRY_HOME=/opt/poetry \
    POETRY_VERTUALENVS_CREATE=false \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFED=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends curl \
    && curl -sSL https://install.python-poetry.org | python3 - \
    && rm -rf /var/lib/apt/lists/*

ENV PATH="${POETRY_HOME}/bin:${PATH}"
WORKDIR /app

COPY pyproject.toml ./
RUN poetry install --only main --no-root --no-interacrion --no-ansi

COPY file_security ./file_security
RUN poetry install --only main --no-interacrion --no-ansi

CMD ["poetry", "run", "uvicorn", "file_security.main:app", "--host", "0.0.0.0", "--port", "8000"]
