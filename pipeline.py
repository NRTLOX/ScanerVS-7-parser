"""
Вся цепочка обработки отчёта одной функцией - без input() и без
захардкоженных путей. Её вызывают и CLI (orchestrator.py), и API (api.py).
"""
import csv
import io
import os
import re

from prepare import extract_bdu_cve_from_report
from find_links import find_se17_links
from getMD import check_links
from getall import getall
from vullist_reader import find_vullist_file

DEFAULT_VULLIST_DIR = "/home/rasulox/Documents/poli/general/const"

# Порядок столбцов результата: [bdu, cve, version, description, severity]
COLUMNS = ['bdu', 'cve', 'version', 'description', 'severity']


def resolve_vullist(path=None):
    """
    Находит файл vullist. Приоритет: явный путь -> VULLIST_PATH ->
    самый свежий vullist* в VULLIST_DIR (по умолчанию const-папка).
    Путь может указывать и на файл, и на директорию.
    Возвращает путь к файлу или None.
    """
    path = path or os.environ.get('VULLIST_PATH')
    if path and os.path.isfile(path):
        return path
    directory = path if path and os.path.isdir(path) else os.environ.get('VULLIST_DIR', DEFAULT_VULLIST_DIR)
    return find_vullist_file(directory)


def run(report_path, vullist_file, ver=17, verbose=False):
    """
    Args:
        report_path: путь к отчёту СканерВС-7 (краткий)
        vullist_file: путь к справочнику уязвимостей ФСТЭК (.csv/.xlsx)
        ver: версия Astra для поиска ссылок - 17 или 18
        verbose: писать причину в ячейку версии, если версия не найдена
    Returns:
        список строк [bdu, cve, version, description, severity]
    """
    print("Извлекаем BDU/CVE из отчета...")
    bdu_cve_data = extract_bdu_cve_from_report(report_path)

    print(f"Ищем ссылки с se{ver}...")
    results = find_se17_links(bdu_cve_data, vullist_file, ver)

    withmd = check_links(results, verbose=verbose)
    return getall(vullist_file, withmd)


def _excel_safe_version(value):
    """
    Excel при открытии .csv двойным кликом сам определяет тип ячейки, и
    значения вроде "1.7" (только цифры и точки, без единой буквы) он
    ошибочно распознаёт как дату и переформатирует. Обёртка ="..."
    заставляет Excel показать значение как текст, без изменения самой
    строки в файле.
    """
    if value and not re.search(r'[A-Za-zА-Яа-яЁё]', value):
        return f'="{value}"'
    return value


def to_csv(rows):
    """Строки результата -> текст CSV (разделитель ';', как раньше)."""
    # Столбец с версией/обновлением - третий (индекс 2)
    safe_rows = [
        row[:2] + [_excel_safe_version(row[2])] + row[3:] if len(row) > 2 else row
        for row in rows
    ]
    buf = io.StringIO()
    csv.writer(buf, delimiter=';').writerows(safe_rows)
    return buf.getvalue()


def write_csv(rows, out_path):
    # utf-8-sig - чтобы Excel сам понял кодировку
    with open(out_path, 'w', newline='', encoding='utf-8-sig') as f:
        f.write(to_csv(rows))


def to_dicts(rows):
    return [dict(zip(COLUMNS, row)) for row in rows]
