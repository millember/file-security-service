#!/usr/bin/env bash

set -euo pipefail

required_variables=(
  FILE_SECURITY_IMAGE
  DEPLOY_HOST
  DEPLOY_PORT
  DEPLOY_USER
  DEPLOY_SSH_PRIVATE_KEY
  DEPLOY_SSH_KNOWN_HOSTS
  GHCR_DEPLOY_USER
  GHCR_DEPLOY_TOKEN
)

for variable_name in "${required_variables[@]}"; do
  if [[ -z "${!variable_name:-}" ]]; then
    echo "Required environment variable is empty: ${variable_name}" >&2
    exit 1
  fi
done

install -d -m 700 "${HOME}/.ssh"
printf '%s\n' "${DEPLOY_SSH_PRIVATE_KEY}" > "${HOME}/.ssh/id_ed25519"
printf '%s\n' "${DEPLOY_SSH_KNOWN_HOSTS}" > "${HOME}/.ssh/known_hosts"
chmod 600 "${HOME}/.ssh/id_ed25519" "${HOME}/.ssh/known_hosts"

ssh_target="${DEPLOY_USER}@${DEPLOY_HOST}"
ssh_control_path="${HOME}/.ssh/file-security-deploy-%C"
ssh_common_options=(
  -o BatchMode=yes
  -o IdentitiesOnly=yes
  -o ControlMaster=auto
  -o "ControlPath=${ssh_control_path}"
  -o ControlPersist=60
  -o ConnectTimeout=15
  -o ServerAliveInterval=15
  -o ServerAliveCountMax=4
)
ssh_options=(-p "${DEPLOY_PORT}" "${ssh_common_options[@]}")
scp_options=(-P "${DEPLOY_PORT}" "${ssh_common_options[@]}")
clamav_enabled="${FILE_SECURITY_CLAMAV_ENABLED:-true}"
root_path="${FILE_SECURITY_ROOT_PATH:-/file-security}"

close_ssh_connection() {
  ssh "${ssh_options[@]}" -O exit "${ssh_target}" >/dev/null 2>&1 || true
}

trap close_ssh_connection EXIT

case "${clamav_enabled,,}" in
  1|true|yes|on|0|false|no|off)
    ;;
  *)
    echo "FILE_SECURITY_CLAMAV_ENABLED must be a boolean value" >&2
    exit 1
    ;;
esac

if [[ ! "${root_path}" =~ ^/[A-Za-z0-9._~/-]+$ || "${root_path}" == */ ]]; then
  echo "FILE_SECURITY_ROOT_PATH must be an absolute URL path without a trailing slash" >&2
  exit 1
fi

for attempt in $(seq 1 6); do
  if ssh "${ssh_options[@]}" "${ssh_target}" \
    "mkdir -p /opt/file-security/deploy/traefik"; then
    break
  fi

  if [[ "${attempt}" -eq 6 ]]; then
    echo "Unable to establish SSH connection after ${attempt} attempts" >&2
    exit 1
  fi

  sleep $((attempt * 2))
done

scp "${scp_options[@]}" deploy/docker-compose.yml \
  "${ssh_target}:/opt/file-security/deploy/docker-compose.yml"
scp "${scp_options[@]}" deploy/traefik/traefik.yml \
  "${ssh_target}:/opt/file-security/deploy/traefik/traefik.yml"
scp "${scp_options[@]}" deploy/traefik/dynamic.yml   "${ssh_target}:/opt/file-security/deploy/traefik/dynamic.yml"
scp "${scp_options[@]}" scripts/restore_db.sh   "${ssh_target}:/opt/file-security/deploy/restore_db.sh"
scp "${scp_options[@]}" scripts/backup_db.sh \
  "${ssh_target}:/opt/file-security/deploy/backup_db.sh"
scp "${scp_options[@]}" scripts/authenticated_smoke.sh \
  "${ssh_target}:/opt/file-security/deploy/authenticated_smoke.sh"

printf '%s' "${GHCR_DEPLOY_TOKEN}" | ssh "${ssh_options[@]}" "${ssh_target}" \
  "docker login ghcr.io --username '${GHCR_DEPLOY_USER}' --password-stdin"

ssh "${ssh_options[@]}" "${ssh_target}" bash -s -- \
  "${FILE_SECURITY_IMAGE}" "${clamav_enabled}" "${root_path}" <<'REMOTE_SCRIPT'
set -euo pipefail

readonly image="$1"
readonly clamav_enabled="$2"
readonly root_path="$3"
readonly deploy_directory="/opt/file-security/deploy"

cd "${deploy_directory}"

if [[ ! -f .env ]]; then
  echo "Missing ${deploy_directory}/.env with FILE_SECURITY_SMOKE_KEY" >&2
  exit 1
fi

if ! grep -q '^POSTGRES_PASSWORD=' .env; then
  printf '\nPOSTGRES_PASSWORD=%s\n' "$(openssl rand -hex 32)" >> .env
fi

chmod 600 .env
chmod 700 backup_db.sh authenticated_smoke.sh restore_db.sh

smoke_key="$(sed -n 's/^FILE_SECURITY_SMOKE_KEY=//p' .env | tail -n 1)"
if [[ -z "${smoke_key}" ]]; then
  echo "Set FILE_SECURITY_SMOKE_KEY in ${deploy_directory}/.env before deploying" >&2
  exit 1
fi

if [[ -f .release.env ]]; then
  previous_image="$(
    sed -n 's/^FILE_SECURITY_IMAGE=//p' .release.env |
    tail -n 1
  )"

  if [[ -n "${previous_image}" && "${previous_image}" != "${image}" ]]; then
    printf '%s\n' "${previous_image}" > .previous_image
  fi
fi

printf 'FILE_SECURITY_IMAGE=%s\n' "${image}" > .release.env
printf 'FILE_SECURITY_CLAMAV_ENABLED=%s\n' "${clamav_enabled}" >> .release.env
printf 'FILE_SECURITY_ROOT_PATH=%s\n' "${root_path}" >> .release.env

compose_options=(
  --project-name file-security-service
  --env-file .env
  --env-file .release.env
  -f docker-compose.yml
)

case "${clamav_enabled,,}" in
  1|true|yes|on)
    compose_options+=(--profile clamav)
    ;;
  0|false|no|off)
    ;;
  *)
    echo "FILE_SECURITY_CLAMAV_ENABLED must be a boolean value" >&2
    exit 1
    ;;
esac

./backup_db.sh "${deploy_directory}"
docker compose "${compose_options[@]}" pull < /dev/null
docker compose "${compose_options[@]}" up -d postgres < /dev/null
docker compose "${compose_options[@]}" config --quiet
docker compose "${compose_options[@]}" run --rm migrate < /dev/null

if [[ "${clamav_enabled,,}" =~ ^(1|true|yes|on)$ ]]; then
  docker compose "${compose_options[@]}" up -d clamav < /dev/null
fi

docker compose "${compose_options[@]}" up -d --no-deps --force-recreate file-security \
  < /dev/null
docker compose "${compose_options[@]}" up -d --no-deps --force-recreate traefik \
  < /dev/null

file_security_container="$(
  docker compose "${compose_options[@]}" ps -q file-security
)"
traefik_container="$(docker compose "${compose_options[@]}" ps -q traefik)"

if [[ -z "${file_security_container}" || -z "${traefik_container}" ]]; then
  echo "Deployment containers were not created" >&2
  docker compose "${compose_options[@]}" ps --all >&2
  exit 1
fi

expected_image_id="$(docker image inspect --format '{{.Id}}' "${image}")"
running_image_id="$(
  docker inspect --format '{{.Image}}' "${file_security_container}"
)"

if [[ "${running_image_id}" != "${expected_image_id}" ]]; then
  echo "Running image does not match release image" >&2
  echo "Expected: ${expected_image_id}" >&2
  echo "Running:  ${running_image_id}" >&2
  exit 1
fi

if [[ "$(docker inspect --format '{{.State.Running}}' "${traefik_container}")" != "true" ]]; then
  echo "Traefik is not running" >&2
  docker logs "${traefik_container}" >&2 || true
  exit 1
fi

if [[ "${clamav_enabled,,}" =~ ^(0|false|no|off)$ ]]; then
  docker compose "${compose_options[@]}" stop clamav < /dev/null 2>/dev/null || true
fi

for attempt in $(seq 1 60); do
  if curl --fail --silent http://127.0.0.1:8001/v1/health/ready >/dev/null; then
    smoke_file="$(mktemp --suffix=.pdf)"
    trap 'rm -f "${smoke_file}"' EXIT
    docker compose "${compose_options[@]}" exec -T file-security python -c 'import sys; from pypdf import PdfWriter; writer = PdfWriter(); writer.add_blank_page(width=72, height=72); writer.write(sys.stdout.buffer)' > "${smoke_file}"

    FILE_SECURITY_BASE_URL="http://127.0.0.1:8001" \
    FILE_SECURITY_API_KEY="${smoke_key}" \
    FILE_SECURITY_SMOKE_FILE="${smoke_file}" \
      ./authenticated_smoke.sh

    echo "Deployment is ready"
    exit 0
  fi

  sleep 2
done

echo "Deployment did not become ready" >&2
exit 1
REMOTE_SCRIPT
