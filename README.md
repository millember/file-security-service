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

poetry run uvicorn file_security.main:app --host 0.0.0.0 --port 8000
```

## Проверка через curl

Файл `photo.jpg` лежит в папке `file/`. Запускать из корня проекта:

```bash
curl -X POST http://127.0.0.1:8001/v1/files/inspect \
  -F "profile=photo" \
  -F "file=@./file/photo.jpg" \
  --output checked.jpg
```

Если запускать из папки `file/`, где лежит сам файл:

```bash
curl -X POST http://127.0.0.1:8001/v1/files/inspect \
  -F "profile=photo" \
  -F "file=@./photo.jpg" \
  --output checked.jpg
```

Проверить результат:

```bash
ls -la checked.jpg
cat checked.jpg
```