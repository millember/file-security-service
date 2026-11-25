#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname -- "$0")/.."

poetry check --lock
poetry run ruff check .
poetry run ruff format --check .
poetry run mypy
poetry run bandit -q -r file_security -ll -s B104
poetry run pip-audit
poetry run pytest --all -x

for script in deploy backup_db restore_db rollback authenticated_smoke; do
  bash -n "scripts/${script}.sh"
done
bash scripts/check_openapi.sh
docker compose --project-directory .. -f ../docker-compose.yml config --quiet
docker build -t file-security-service:2.0.0 .
