#!/usr/bin/env bash

set -euo pipefail

: "${FILE_SECURITY_BASE_URL:?required}"
: "${FILE_SECURITY_API_KEY:?required}"
: "${FILE_SECURITY_SMOKE_FILE:?required}"

output="$(mktemp)"

cleanup() {
  rm -f "${output}"
}

trap cleanup EXIT

curl \
  --fail \
  --silent \
  --show-error \
  -H "Authorization: Bearer ${FILE_SECURITY_API_KEY}" \
  -F "profile=document" \
  -F "file=@${FILE_SECURITY_SMOKE_FILE}" \
  "${FILE_SECURITY_BASE_URL}/v1/files/inspect" \
  --output "${output}"

test -s "${output}"

echo "Authenticated smoke passed"
