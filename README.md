# СканерВС Parser Gen2

Парсер для обработки отчетов СканерВС-7 с автоматическим поиском оперативных обновлений Astra Linux.

## Описание

Система автоматически:
1. Извлекает BDU/CVE из отчета СканерВС
2. Находит ссылки на оперативные обновления в базе ФСТЭК
3. Парсит версии пакетов из wiki Astra Linux (с кешированием)
4. Обогащает данные описанием и уровнем опасности

## Структура

- `prepare.py` - извлечение BDU/CVE из отчета
- `find_links.py` - поиск ссылок на обновления (se17/se18)
- `getMD.py` - парсинг версий пакетов с wiki (с кешированием)
- `getall.py` - обогащение данными из vullist
- `vullist_reader.py` - чтение vullist (.csv/.xlsx)
- `pipeline.py` - вся цепочка одной функцией `run()` + запись CSV
- `orchestrator.py` - CLI
- `api.py` - HTTP API

## Установка

```bash
pip install -r requirements.txt
```

## CLI

Интерактивно, как раньше (скрипт сам задаст вопросы):

```bash
python orchestrator.py
```

Без вопросов (для скриптов и пайплайнов):

```bash
python orchestrator.py --report otchet.txt --ver 17 --verbose --out results.csv
```

| Аргумент | Что | По умолчанию |
|---|---|---|
| `--report` | отчёт СканерВС-7 (краткий) | спросит |
| `--ver` | 17 или 18 | 17 |
| `--verbose` | писать причину в ячейку версии, если версия не найдена | выкл |
| `--vullist` | файл vullist или папка с ним | `VULLIST_PATH` / `VULLIST_DIR` / const-папка |
| `--out` | файл результата | `results.csv` |

## API

```bash
uvicorn api:app --host 0.0.0.0 --port 8000
```

Обработка долгая (сотни запросов к wiki), поэтому основной режим - задачи:

```bash
# отправить отчёт -> вернётся id
curl -F report=@otchet.txt -F ver=17 -F verbose=true http://HOST:8000/jobs

# статус: queued / running / done / failed
curl http://HOST:8000/jobs/<id>

# результат: CSV или JSON
curl -o results.csv http://HOST:8000/jobs/<id>/result
curl "http://HOST:8000/jobs/<id>/result?format=json"
```

Синхронно, одним запросом (соединение висит, пока идёт обработка):

```bash
curl -F report=@otchet.txt -F ver=17 -o results.csv http://HOST:8000/parse
```

Проба для k8s: `GET /healthz`.

Задачи выполняются по одной: кеш ссылок читается и перезаписывается целиком,
параллельные прогоны затёрли бы друг друга. По той же причине сервис рассчитан
на **одну реплику**. Если процесс перезапустился, недоделанные задачи
помечаются `failed` (`interrupted by restart`).

## Переменные окружения

| Переменная | Что | По умолчанию |
|---|---|---|
| `VULLIST_PATH` | путь к файлу vullist | - |
| `VULLIST_DIR` | папка, где искать самый свежий `vullist*` | `/home/rasulox/Documents/poli/general/const` |
| `LINK_CACHE_FILE` | кеш ссылок wiki | `link_cache.json` |
| `DATA_DIR` | отчёты и результаты задач API | `./data` |

В контейнере `LINK_CACHE_FILE`, `DATA_DIR` и vullist должны лежать на постоянном томе.

## Кеширование

Ссылки на wiki кешируются в `link_cache.json` для ускорения повторных запусков.
При первом запуске: 500-1000 HTTP запросов
При повторных: только новые ссылки

## Зависимости

- vullist - база уязвимостей ФСТЭК (.csv или .xlsx, см. переменные окружения)
