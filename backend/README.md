# file-security-service
Сервис безопасной проверки загружаемых файлов: определение реального формата, проверка структуры, ClamAV-сканирование и нормализация изображений.


## Poetry

Во всех версиях зависимости управляются через Poetry:

```bash
poetry lock
poetry install
poetry run pytest
poetry run uvicorn ...
```

`poetry.lock` намеренно не печатается в учебнике: его генерирует Poetry. После изменения `pyproject.toml` выполняй:

```bash
poetry lock
poetry install
```

и коммить `poetry.lock` вместе с `pyproject.toml`.

## Правило перехода к следующей версии

Не переходи дальше, пока тесты текущей версии не зелёные.

```text
код → тесты → ручная проверка → commit → tag → следующий шаг
```

## Установить/обновить зависимости и запустить тесты

```bash
poetry lock
poetry install
poetry run pytest

poetry run uvicorn file_security.main:app --host 0.0.0.0 --port 8001
```

## Проверка через curl

Файл `photo.jpg` лежит в папке `file/`. Запускать из корня проекта:

```bash
curl -X POST http://127.0.0.1:8001/v1/files/inspect \
  -H "Authorization: Bearer ${FILE_SECURITY_API_KEY}" \
  -F "profile=photo" \
  -F "file=@./file/photo.jpg" \
  --output checked.jpg
```

Если запускать из папки `file/`, где лежит сам файл:

```bash
curl -X POST http://127.0.0.1:8001/v1/files/inspect \
  -H "Authorization: Bearer ${FILE_SECURITY_API_KEY}" \
  -F "profile=photo" \
  -F "file=@./photo.jpg" \
  --output checked.jpg
```

Проверить результат:

```bash
ls -la checked.jpg
cat checked.jpg
```

## CI/CD и релиз

GitHub Actions запускает Ruff, MyPy, Bandit, pip-audit, unit/integration-тесты,
собирает образ, проверяет его Trivy и публикует в GHCR. Тег `v*` дополнительно
запускает production-деплой с backup PostgreSQL и Alembic-миграциями.

В production существующий Nginx принимает внешний HTTP-трафик и передаёт маршрут
`/file-security` на Traefik по `127.0.0.1:8001`. Traefik обнаруживает контейнер
приложения через Docker provider; порт приложения наружу не публикуется. После
readiness deploy выполняет запрос с API-токеном и тестовым PDF.

В `Settings → Secrets and variables → Actions` нужны repository secrets:

- `DEPLOY_HOST`, `DEPLOY_PORT`, `DEPLOY_USER`;
- `DEPLOY_SSH_PRIVATE_KEY`, `DEPLOY_SSH_KNOWN_HOSTS`;
- `GHCR_DEPLOY_USER`, `GHCR_DEPLOY_TOKEN` с правом `read:packages`;
- `FILE_SECURITY_CLAMAV_ENABLED`, `FILE_SECURITY_ROOT_PATH`.

`GITHUB_TOKEN` создаётся GitHub автоматически. Отдельный secret PostgreSQL не
нужен: при первом деплое пароль генерируется на сервере и сохраняется только в
`/opt/file-security/deploy/.env`. В этом файле заранее должен быть задан
`FILE_SECURITY_API_TOKEN` с управляемым ключом, имеющим `files.inspect` (имя сохранено для deploy smoke). Общий токен v1.2 больше не принимается.

Релиз `v1.0.0` создаётся только после зелёного workflow:

```bash
git tag v1.0.0
git push origin v1.0.0
```
