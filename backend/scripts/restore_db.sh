#!/usr/bin/env bash
set -euo pipefail

backup="$(realpath "${1:?usage: restore_db.sh <backup.sql.gz> [deploy directory]}")"
cd "${2:-/opt/file-security/deploy}"
gzip -t -- "${backup}"

compose=(docker compose --project-name file-security-service --env-file .env
         --env-file .release.env -f docker-compose.yml)
running="$("${compose[@]}" ps -q file-security)"
if [[ -n "${running}" ]]; then
  echo "Stop the API before restoring to an empty database." >&2
  exit 1
fi

pg_query() {
  "${compose[@]}" exec -T postgres sh -c '
    exec psql --no-psqlrc --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" --set ON_ERROR_STOP=1 "$@"
  ' psql "$@"
}

relations="$(pg_query -Atc "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'public';")"
if [[ "${relations}" != 0 ]]; then
  echo "Target database is not empty. Use a fresh recovery database." >&2
  exit 1
fi
gzip -dc -- "${backup}" | pg_query --single-transaction
