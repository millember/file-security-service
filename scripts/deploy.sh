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
ssh_options=(-p "${DEPLOY_PORT}")

ssh "${ssh_options[@]}" "${ssh_target}" "mkdir -p /opt/file-security/deploy"
scp -P "${DEPLOY_PORT}" deploy/docker-compose.yml \
  "${ssh_target}:/opt/file-security/deploy/docker-compose.yml"

printf '%s' "${GHCR_DEPLOY_TOKEN}" | ssh "${ssh_options[@]}" "${ssh_target}" \
  "docker login ghcr.io --username '${GHCR_DEPLOY_USER}' --password-stdin"

ssh "${ssh_options[@]}" "${ssh_target}" bash -s -- "${FILE_SECURITY_IMAGE}" <<'REMOTE_SCRIPT'
set -euo pipefail

readonly image="$1"
readonly deploy_directory="/opt/file-security/deploy"

cd "${deploy_directory}"

if [[ ! -f .env ]]; then
  echo "Missing ${deploy_directory}/.env with FILE_SECURITY_API_TOKEN" >&2
  exit 1
fi

printf 'FILE_SECURITY_IMAGE=%s\n' "${image}" > .release.env

docker compose \
  --env-file .env \
  --env-file .release.env \
  -f docker-compose.yml \
  pull

docker compose \
  --env-file .env \
  --env-file .release.env \
  -f docker-compose.yml \
  up -d

for attempt in $(seq 1 60); do
  if curl --fail --silent http://127.0.0.1:8001/v1/health/ready >/dev/null; then
    echo "Deployment is ready"
    exit 0
  fi

  sleep 2
done

echo "Deployment did not become ready" >&2
exit 1
REMOTE_SCRIPT
