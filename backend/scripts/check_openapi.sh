#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname -- "$0")/.."
poetry run python -m scripts.export_openapi --check
