"""
HTTP API парсера.

Обработка отчёта долгая (сотни запросов к wiki Astra), поэтому основной
режим - задачи: загрузил отчёт -> получил id -> опрашиваешь статус ->
забираешь результат.

    POST /jobs                  отчёт файлом (поле report) + ver, verbose -> {"id": ...}
    GET  /jobs/{id}             статус: queued / running / done / failed
    GET  /jobs/{id}/result      результат: CSV (по умолчанию) или ?format=json
    POST /parse                 то же самое синхронно - ответ сразу CSV (может ждать минутами)
    GET  /healthz               проба для k8s

Запуск: uvicorn api:app --host 0.0.0.0 --port 8000

Настройки через окружение:
    DATA_DIR         куда складывать отчёты и результаты задач (по умолчанию ./data)
    LINK_CACHE_FILE  кеш ссылок wiki (см. getMD.py)
    VULLIST_PATH / VULLIST_DIR  где искать vullist (см. pipeline.py)
"""
import asyncio
import json
import os
import tempfile
import threading
import traceback
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import JSONResponse, PlainTextResponse

import pipeline

DATA_DIR = os.environ.get('DATA_DIR', 'data')
JOBS_DIR = os.path.join(DATA_DIR, 'jobs')
os.makedirs(JOBS_DIR, exist_ok=True)

app = FastAPI(title='СканерВС parser')

# Один воркер: getMD читает и перезаписывает кеш ссылок целиком, два
# параллельных прогона затёрли бы записи друг друга. Задачи встают в очередь.
executor = ThreadPoolExecutor(max_workers=1)
jobs_lock = threading.Lock()


def _now():
    return datetime.now(timezone.utc).isoformat()


def _job_dir(job_id):
    return os.path.join(JOBS_DIR, job_id)


def _save_meta(job_id, meta):
    path = os.path.join(_job_dir(job_id), 'meta.json')
    tmp = path + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump(meta, f, ensure_ascii=False, indent=2)
    os.replace(tmp, path)


def _load_meta(job_id):
    # id приходит из URL - не даём выйти за пределы JOBS_DIR
    try:
        uuid.UUID(job_id)
    except ValueError:
        raise HTTPException(404, 'job not found')
    path = os.path.join(_job_dir(job_id), 'meta.json')
    if not os.path.exists(path):
        raise HTTPException(404, 'job not found')
    with open(path, encoding='utf-8') as f:
        return json.load(f)


def _update_meta(job_id, **fields):
    with jobs_lock:
        meta = _load_meta(job_id)
        meta.update(fields)
        _save_meta(job_id, meta)


def _resolve_vullist_or_500():
    vullist_file = pipeline.resolve_vullist()
    if not vullist_file:
        raise HTTPException(500, 'vullist not found: set VULLIST_PATH or VULLIST_DIR')
    return vullist_file


def _run_job(job_id, ver, verbose):
    job_dir = _job_dir(job_id)
    _update_meta(job_id, status='running', started_at=_now())
    try:
        vullist_file = _resolve_vullist_or_500()
        rows = pipeline.run(os.path.join(job_dir, 'report'), vullist_file, ver=ver, verbose=verbose)
        with open(os.path.join(job_dir, 'rows.json'), 'w', encoding='utf-8') as f:
            json.dump(rows, f, ensure_ascii=False)
        _update_meta(job_id, status='done', finished_at=_now(), rows=len(rows), vullist=vullist_file)
    except Exception as e:
        traceback.print_exc()
        detail = e.detail if isinstance(e, HTTPException) else f'{type(e).__name__}: {e}'
        _update_meta(job_id, status='failed', finished_at=_now(), error=detail)


def _fail_interrupted_jobs():
    """
    Очередь живёт в памяти процесса. Если под перезапустился, задачи в
    статусе queued/running уже никто не выполнит - помечаем их failed,
    чтобы клиент не ждал вечно.
    """
    for job_id in os.listdir(JOBS_DIR):
        try:
            meta = _load_meta(job_id)
        except HTTPException:
            continue
        if meta.get('status') in ('queued', 'running'):
            meta.update(status='failed', finished_at=_now(), error='interrupted by restart')
            _save_meta(job_id, meta)


_fail_interrupted_jobs()


def _check_ver(ver):
    if ver not in (17, 18):
        raise HTTPException(422, 'ver must be 17 or 18')


@app.get('/healthz')
def healthz():
    return {'status': 'ok'}


@app.post('/jobs', status_code=202)
async def create_job(report: UploadFile = File(...), ver: int = Form(17), verbose: bool = Form(False)):
    _check_ver(ver)
    job_id = str(uuid.uuid4())
    os.makedirs(_job_dir(job_id))
    with open(os.path.join(_job_dir(job_id), 'report'), 'wb') as f:
        f.write(await report.read())

    meta = {
        'id': job_id,
        'status': 'queued',
        'filename': report.filename,
        'ver': ver,
        'verbose': verbose,
        'created_at': _now(),
    }
    with jobs_lock:
        _save_meta(job_id, meta)
    executor.submit(_run_job, job_id, ver, verbose)
    return meta


@app.get('/jobs/{job_id}')
def get_job(job_id: str):
    return _load_meta(job_id)


@app.get('/jobs/{job_id}/result')
def get_result(job_id: str, format: str = 'csv'):
    meta = _load_meta(job_id)
    if meta['status'] != 'done':
        raise HTTPException(409, f"job is {meta['status']}")
    with open(os.path.join(_job_dir(job_id), 'rows.json'), encoding='utf-8') as f:
        rows = json.load(f)
    if format == 'json':
        return JSONResponse(pipeline.to_dicts(rows))
    return _csv_response(rows, f"results_{job_id}.csv")


@app.post('/parse')
async def parse_sync(report: UploadFile = File(...), ver: int = Form(17), verbose: bool = Form(False)):
    _check_ver(ver)
    vullist_file = _resolve_vullist_or_500()
    with tempfile.NamedTemporaryFile(dir=DATA_DIR, delete=False) as tmp:
        tmp.write(await report.read())
    try:
        # через тот же executor - чтобы не пересекаться с задачами по кешу
        future = executor.submit(pipeline.run, tmp.name, vullist_file, ver, verbose)
        rows = await asyncio.wrap_future(future)
    finally:
        os.unlink(tmp.name)
    return _csv_response(rows, 'results.csv')


def _csv_response(rows, filename):
    # BOM - чтобы Excel сам понял кодировку, как у CLI
    return PlainTextResponse(
        '﻿' + pipeline.to_csv(rows),
        media_type='text/csv; charset=utf-8',
        headers={'Content-Disposition': f'attachment; filename="{filename}"'},
    )
