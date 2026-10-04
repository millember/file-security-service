#!/usr/bin/env bash

set -euo pipefail

output="project-full.md"
temporary_output="$(mktemp)"

cleanup() {
  rm -f "${temporary_output}"
}

trap cleanup EXIT

cat > "${temporary_output}" <<'EOF'
# Полный код проекта

В документ включены все файлы проекта, отслеживаемые Git. Содержимое бинарных
файлов не вставляется, но они перечислены с размером и контрольной суммой.
EOF

while IFS= read -r -d '' file; do
  printf '\n## `%s`\n\n' "${file}" >> "${temporary_output}"

  if ! grep -Iq '' "${file}"; then
    printf '_Бинарный файл: %s байт, SHA-256 `%s`._\n' \
      "$(wc -c < "${file}")" \
      "$(sha256sum "${file}" | cut -d ' ' -f 1)" \
      >> "${temporary_output}"
    continue
  fi

  case "${file}" in
    *.py) language="python" ;;
    *.toml|poetry.lock) language="toml" ;;
    *.yml|*.yaml) language="yaml" ;;
    *.sh) language="bash" ;;
    *.md|*/README|README) language="markdown" ;;
    *.ini|*.cfg|*.conf) language="ini" ;;
    *.json) language="json" ;;
    Dockerfile|*/Dockerfile) language="dockerfile" ;;
    .env.example|*/.env.example) language="dotenv" ;;
    .gitignore|*.gitignore) language="gitignore" ;;
    *) language="text" ;;
  esac

  printf '~~~%s\n' "${language}" >> "${temporary_output}"
  cat "${file}" >> "${temporary_output}"
  printf '\n~~~\n' >> "${temporary_output}"
done < <(git ls-files -z | sort -z)

mv "${temporary_output}" "${output}"
trap - EXIT

echo "Готово: ${output}"
