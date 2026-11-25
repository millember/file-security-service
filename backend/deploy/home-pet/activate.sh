#!/usr/bin/env bash
set -euo pipefail
umask 077

if (( EUID != 0 )); then
  printf 'Run with sudo from the server terminal.\n' >&2
  exit 1
fi
release="$(cd "$(dirname -- "$0")" && pwd)"
base="$(realpath "${1:?usage: sudo ./activate.sh /home/serveradmin/services}")"
route="$base/traefik/dynamic/pet.yaml"
site="$base/pet/site/file-security"
lock="$base/.home-server-deploy-lock"
backup="$release/private"
old_app=pet-file-api-1
old_db=pet-file-db-1
new_app=pet-file-api-v2
endpoint=https://pet.oppennec.ru:4443
curl_local=(curl --noproxy '*' --silent --show-error --fail --max-time 10
            --resolve pet.oppennec.ru:4443:127.0.0.1)

cd "$release"
sha256sum --status -c SHA256SUMS
mkdir "$lock"
old_stopped=0
route_switched=0
site_switched=0
success=0
temporary_route=""
temporary_index=""
restore_file() {
  local source="$1" target="$2" temporary
  temporary="$(mktemp "$(dirname "$target")/.file-security-restore.XXXXXX")"
  cp --preserve=mode,ownership "$source" "$temporary"
  mv -T "$temporary" "$target"
}
cleanup() {
  local code=$?
  trap - EXIT
  if (( ! success )); then
    if (( old_stopped )); then
      docker start "$old_app" >/dev/null || echo "Could not restart previous API" >&2
    fi
    if (( route_switched )); then
      restore_file "$backup/pet.yaml" "$route" || echo "Could not restore route" >&2
    fi
    if (( site_switched )); then
      restore_file "$backup/index.html" "$site/index.html" || echo "Could not restore index" >&2
    fi
  fi
  if [[ -n "$temporary_route" ]]; then rm -f -- "$temporary_route"; fi
  if [[ -n "$temporary_index" ]]; then rm -f -- "$temporary_index"; fi
  rmdir "$lock"
  exit "$code"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
mkdir -p "$backup"
chmod 700 "$backup"

test -f "$route"
test -f "$site/index.html"
grep -q 'http://pet-file-api-1:8001' "$route"
test "$(docker inspect --format '{{.State.Running}}' "$old_app")" = true
test "$(docker inspect --format '{{.State.Running}}' "$old_db")" = true
docker network inspect proxy >/dev/null
if [[ ! -f "$backup/database.env" ]]; then
  printf 'POSTGRES_PASSWORD=%s\n' "$(openssl rand -hex 32)" > "$backup/database.env"
fi
compose=(docker compose --env-file "$backup/database.env" -f "$release/compose.yaml")
"${compose[@]}" config --quiet
"${compose[@]}" build file-api
"${compose[@]}" up -d --wait --wait-timeout 70 file-db
relations="$("${compose[@]}" exec -T file-db psql -U file_security -d file_security -Atc "SELECT count(*) FROM pg_tables WHERE schemaname='public';")"
if [[ "$relations" != 0 ]]; then
  echo "Candidate database is not empty. Inspect the previous attempt before retrying." >&2
  exit 1
fi
cp --preserve=mode,ownership "$route" "$backup/pet.yaml"
cp --preserve=mode,ownership "$site/index.html" "$backup/index.html"

docker stop "$old_app" >/dev/null
old_stopped=1
docker exec "$old_db" sh -c 'exec pg_dump --no-owner --no-acl -U "$POSTGRES_USER" -d "$POSTGRES_DB"' |
  gzip > "$backup/database.sql.gz"
gzip -t "$backup/database.sql.gz"
gzip -dc "$backup/database.sql.gz" |
  "${compose[@]}" exec -T file-db psql -U file_security -d file_security -v ON_ERROR_STOP=1 --single-transaction
"${compose[@]}" run --rm --no-deps file-api alembic upgrade head
"${compose[@]}" run --rm --no-deps file-api bootstrap-admin > "$backup/admin.key"
"${compose[@]}" up -d --no-build --no-deps file-api

ready=0
for attempt in $(seq 1 30); do
  if docker exec "$new_app" python -c     'import urllib.request; urllib.request.urlopen("http://127.0.0.1:8001/v1/health/ready", timeout=2).close()' 2>/dev/null; then
    ready=1
    break
  fi
  sleep 1
done
test "$ready" = 1
docker exec -i "$new_app" python -c '
import json
import sys
from io import BytesIO
from pypdf import PdfWriter
from urllib.request import Request, urlopen
key = sys.stdin.readline().strip()
payload = {
    "project_code": "home-file-security",
    "project_name": "File Security",
    "name": "pet-gateway-v2",
    "environment": "live",
    "scopes": ["files.inspect"],
}
request = Request(
    "http://127.0.0.1:8001/v1/admin/api-keys",
    data=json.dumps(payload).encode(),
    headers={"Authorization": "Bearer " + key, "Content-Type": "application/json"},
)
with urlopen(request, timeout=10) as response:
    gateway = json.load(response)["api_key"]

buffer = BytesIO()
writer = PdfWriter()
writer.add_blank_page(width=72, height=72)
writer.write(buffer)
pdf = buffer.getvalue()
boundary = "file-security-release-boundary"
multipart = (
    f"--{boundary}\r\nContent-Disposition: form-data; name=profile\r\n\r\ndocument\r\n"
    f"--{boundary}\r\nContent-Disposition: form-data; name=file; filename=probe.pdf\r\n"
    "Content-Type: application/pdf\r\n\r\n"
).encode() + pdf + f"\r\n--{boundary}--\r\n".encode()
probe = Request(
    "http://127.0.0.1:8001/v1/files/inspect",
    data=multipart,
    headers={
        "Authorization": "Bearer " + gateway,
        "Content-Type": f"multipart/form-data; boundary={boundary}",
    },
)
with urlopen(probe, timeout=10) as response:
    if response.read() != pdf or not response.headers.get("X-Request-ID"):
        raise SystemExit("New API failed the authenticated preflight")
print(gateway)
' < "$backup/admin.key" > "$backup/gateway.key"

cmp -s "$route" "$backup/pet.yaml"
temporary_route="$(mktemp "$base/traefik/.pet-release.XXXXXX")"
python3 - "$route" "$backup/gateway.key" "$temporary_route" <<'PY'
from pathlib import Path
import re
import sys

path, key_path, output = map(Path, sys.argv[1:])
key = key_path.read_text().strip()
if not re.fullmatch(r"[A-Za-z0-9_.-]+", key):
    raise SystemExit("Unexpected managed key format")
text = path.read_text()
start = text.index("    pet-file-auth:\n")
end = text.index("\n    pet-file-path:", start)
updated, count = re.subn(
    r"(?m)^([ ]+customRequestHeaders: \{Authorization: ).*\}$",
    lambda match: match[1] + f'"Bearer {key}"' + "}",
    text[start:end],
)
if count != 1 or text.count("http://pet-file-api-1:8001") != 1:
    raise SystemExit("Unexpected existing Traefik route")
text = text[:start] + updated + text[end:]
Path(output).write_text(text.replace("http://pet-file-api-1:8001", "http://pet-file-api-v2:8001"))
PY
chown --reference="$route" "$temporary_route"
chmod --reference="$route" "$temporary_route"
mv -T "$temporary_route" "$route"
route_switched=1

docker exec "$new_app" python -c 'import sys; from pypdf import PdfWriter; writer = PdfWriter(); writer.add_blank_page(width=72, height=72); writer.write(sys.stdout.buffer)' > "$backup/probe.pdf"
for attempt in $(seq 1 20); do
  if "${curl_local[@]}" -F profile=document -F "file=@$backup/probe.pdf"        -D "$backup/probe.headers" -o "$backup/probe.result" "$endpoint/file-api/inspect" 2>/dev/null &&
     cmp -s "$backup/probe.pdf" "$backup/probe.result" &&
     grep -qi '^x-request-id:' "$backup/probe.headers"; then
    break
  fi
  if (( attempt == 20 )); then echo "Public file smoke failed" >&2; exit 1; fi
  sleep 1
done

find "$release/site/assets" -maxdepth 1 -type f -exec install -m 0644 -t "$site/assets" {} +
temporary_index="$(mktemp "$site/.index-release.XXXXXX")"
install -m 0644 "$release/site/index.html" "$temporary_index"
chown --reference="$site/index.html" "$temporary_index"
mv -T "$temporary_index" "$site/index.html"
site_switched=1
"${curl_local[@]}" "$endpoint/file-security/" -o "$backup/page.html"
cmp -s "$backup/page.html" "$release/site/index.html"
"${curl_local[@]}" "$endpoint/tictac/" -o /dev/null

success=1
printf 'File Security v2.0.0 active at https://pet.oppennec.ru/file-security/\n'
printf 'Rollback copies and previous DB: %s\n' "$backup"
