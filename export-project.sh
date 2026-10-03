#!/usr/bin/env bash

set -e

OUTPUT="project-full.md"

# Если файл уже существует — очищаем его.
# Если не существует — создаём.
: > "$OUTPUT"

echo "# Полный код проекта" >> "$OUTPUT"
echo >> "$OUTPUT"

find . -type f \
  \( \
    -name "*.py" \
    -o -name "*.toml" \
    -o -name "*.yml" \
    -o -name "*.yaml" \
    -o -name "Dockerfile" \
  \) \
  -not -path "./.venv/*" \
  -not -path "./.git/*" \
  -not -path "*/__pycache__/*" \
  -not -path "./.pytest_cache/*" \
  -not -path "./.ruff_cache/*" \
  -print0 \
| sort -z \
| while IFS= read -r -d '' file; do

    printf '\n## %s\n\n' "$file" >> "$OUTPUT"

    case "$file" in
        *.py)
            language="python"
            ;;
        *.toml)
            language="toml"
            ;;
        *.yml|*.yaml)
            language="yaml"
            ;;
        */Dockerfile|./Dockerfile)
            language="dockerfile"
            ;;
        *)
            language=""
            ;;
    esac

    printf '~~~%s\n' "$language" >> "$OUTPUT"
    cat "$file" >> "$OUTPUT"
    printf '\n~~~\n' >> "$OUTPUT"

done

echo "Готово: $OUTPUT"
