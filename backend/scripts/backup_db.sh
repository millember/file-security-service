#!/usr/bin/env bash

set -euo pipefail
umask 077

deploy_directory="$(realpath "${1:-/opt/file-security/deploy}")"
readonly backup_directory="${deploy_directory}/backups"

cd "${deploy_directory}"

if [[ ! -f .env || ! -f .release.env ]]; then
  exit 0
fi

compose_options=(
  --project-name file-security-service
  --env-file .env
  --env-file .release.env
  -f docker-compose.yml
)

postgres_container="$(docker compose "${compose_options[@]}" ps -q postgres)"
if [[ -z "${postgres_container}" ]] || ! docker inspect --format '{{.State.Running}}' "${postgres_container}" | grep -qx true; then
  exit 0
fi

mkdir -p "${backup_directory}"
backup_path="${backup_directory}/file-security-$(date -u +%Y%m%dT%H%M%SZ).sql.gz"

partial="$(mktemp "${backup_path}.XXXXXX")"
trap 'rm -f -- "${partial}"' EXIT
docker compose "${compose_options[@]}" exec -T postgres \
  sh -c 'pg_dump --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" --clean --if-exists --no-owner' \
  < /dev/null \
  | gzip > "${partial}"
gzip -t -- "${partial}"
mv -T -- "${partial}" "${backup_path}"

find "${backup_directory}" -type f -name '*.sql.gz' -mtime +14 -delete
echo "Database backup created: ${backup_path}"
