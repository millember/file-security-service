#!/usr/bin/env bash

set -euo pipefail

required_variables=(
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

if [[ "${CONFIRM_ROLLBACK:-}" != "yes" ]]; then
  echo "Set CONFIRM_ROLLBACK=yes" >&2
  exit 1
fi

install -d -m 700 "${HOME}/.ssh"
printf '%s\n' "${DEPLOY_SSH_PRIVATE_KEY}" > "${HOME}/.ssh/id_ed25519"
printf '%s\n' "${DEPLOY_SSH_KNOWN_HOSTS}" > "${HOME}/.ssh/known_hosts"
chmod 600 "${HOME}/.ssh/id_ed25519" "${HOME}/.ssh/known_hosts"

ssh_target="${DEPLOY_USER}@${DEPLOY_HOST}"

printf '%s' "${GHCR_DEPLOY_TOKEN}" |
  ssh -p "${DEPLOY_PORT}" "${ssh_target}"     "docker login ghcr.io --username '${GHCR_DEPLOY_USER}' --password-stdin"

ssh -p "${DEPLOY_PORT}" "${ssh_target}" 'bash -s' <<'REMOTE_SCRIPT'
set -euo pipefail

readonly deploy_directory="/opt/file-security/deploy"
cd "${deploy_directory}"

if [[ ! -s .previous_image ]]; then
  echo "Previous image is unknown" >&2
  exit 1
fi

previous_image="$(cat .previous_image)"

if [[ ! -f .env || ! -f .release.env ]]; then
  echo "Deployment environment is incomplete" >&2
  exit 1
fi

clamav_enabled="$(
  sed -n 's/^FILE_SECURITY_CLAMAV_ENABLED=//p' .release.env |
  tail -n 1
)"
root_path="$(
  sed -n 's/^FILE_SECURITY_ROOT_PATH=//p' .release.env |
  tail -n 1
)"

printf 'FILE_SECURITY_IMAGE=%s\n' "${previous_image}" > .release.env
printf 'FILE_SECURITY_CLAMAV_ENABLED=%s\n' "${clamav_enabled:-true}" >> .release.env
printf 'FILE_SECURITY_ROOT_PATH=%s\n' "${root_path:-/file-security}" >> .release.env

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
esac

docker compose "${compose_options[@]}" pull file-security
docker compose "${compose_options[@]}" up -d --no-deps file-security

for attempt in $(seq 1 60); do
  if curl --fail --silent http://127.0.0.1:8001/v1/health/ready >/dev/null; then
    echo "Application rollback completed: ${previous_image}"
    echo "Database schema was NOT downgraded."
    exit 0
  fi

  sleep 2
done

echo "Rollback image did not become ready" >&2
exit 1
REMOTE_SCRIPT
