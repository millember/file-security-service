# File Security

Один Git-репозиторий для сервиса и интерфейса:

- `backend/` — существующий FastAPI, Poetry, миграции и тесты.
- `frontend/` — самостоятельный React/TypeScript/Vite, npm lockfile и тесты.
- `.git/` в корне сохраняет историю, ветки, remotes и исходный индекс. Старые пути в истории доступны через `git log --follow` после фиксации переноса.

## Запуск

С ClamAV: `docker compose up -d --build`. Фронтенд: http://127.0.0.1:8089/file-security/ .
Без антивируса: `docker compose -f docker-compose.yml -f compose.no-antivirus.yaml up -d --build`.
В облегчённом режиме контейнер ClamAV не запускается; форма показывает, что антивирусная проверка не выполнялась.

Без Docker: из `backend/` выполнить `poetry install`, настроить `DATABASE_URL`, выполнить
`poetry run alembic upgrade head`, затем `FILE_SECURITY_CLAMAV_ENABLED=false poetry run uvicorn file_security.main:app --host 127.0.0.1 --port 8001`.
Из `frontend/`: `npm ci`, `npm run dev`. Dev-прокси читает управляемый `FILE_SECURITY_API_KEY` из окружения процесса Vite; ключ не включается в браузерную сборку.

## Ключи доступа v1.3

После запуска PostgreSQL, миграций и приложения создайте первый admin key:

```bash
docker compose exec app bootstrap-admin
# Без Docker: из backend/ — poetry run bootstrap-admin
```

Команда выводит секрет один раз. Сохраните его в хранилище секретов.
Через `POST /v1/admin/api-keys` с admin key создайте отдельный ключ для интерфейса:

```json
{"project_code":"file-security-demo","project_name":"File Security Demo","name":"frontend","environment":"dev","scopes":["files.inspect"]}
```

Передайте полученный `api_key` в окружение `FILE_SECURITY_API_KEY`, затем выполните
`docker compose up -d frontend`. Для Vite задайте эту переменную до `npm run dev`.
В Docker ключ подставляется только в конфигурацию Nginx; admin key интерфейсу не передаётся.
Admin API также предоставляет GET списка, POST `/{key_id}/rotate` и POST `/{key_id}/revoke`.
После отзыва ключ получает 401; без требуемого scope — 403. Даты `expires_at` должны содержать часовой пояс.
`FILE_SECURITY_API_TOKEN` больше не является серверной настройкой авторизации.
В старом deploy-скрипте это имя используется только для smoke-запроса: его значение
нужно заменить управляемым ключом со scope `files.inspect` до релиза v1.3.

## Проверки

Из `backend/`: `poetry run pytest`, `poetry check --lock`, `poetry run ruff check .`,
`poetry run ruff format --check .`, `poetry run mypy`.
`poetry run pytest --all` дополнительно требует отдельную тестовую PostgreSQL (`DATABASE_URL`)
с применёнными миграциями и ClamAV (`CLAMAV_HOST`, `CLAMAV_PORT`); рабочую БД использовать нельзя.
Из `frontend/`: `npm test -- --maxWorkers=4`, `npm run lint`, `npm run build`.

## Пет-проект

Репозиторий находится в `home-server/services/pet/file-security/` и ведётся отдельно от инфраструктурного Git.
На сервере страница `/file-security/` обслуживается pet-web; POST `/file-api/inspect` проксируется во внутренний API.
API и PostgreSQL не публикуют порты хоста. Для новой версии gateway должен передавать управляемый ключ только со scope `files.inspect`.
Общий `dev-project-token` больше не принимается. Перед обновлением сервера нужно заменить ключ в конфигурации gateway. Nginx ограничивает размер, частоту и параллелизм запросов.
На сервере ClamAV отключён, контейнер антивируса отсутствует. Исходный production-деплой сохранён в `backend/deploy/`.

Определение формата и структурная проверка не гарантируют безопасность содержимого. DOC/XLS проверяются только по сигнатуре.
После ответа временный файл удаляется; журнал хранит хеш и результат проверки. Отдельные production-сборки выполняются существующим `make pet-package` из home-server.
