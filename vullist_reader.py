"""
Общий модуль для чтения справочника уязвимостей (vullist).

Поддерживает файлы в форматах .xlsx/.xlsm (через openpyxl) и .csv
(через csv.reader, разделитель ';', с автоопределением кодировки).

Перед настоящей строкой заголовков в файле идут служебные строки
("Описание уязвимостей", "Общая информация" и т.п.) - они пропускаются
автоматически: ищется строка, первая ячейка которой - "Идентификатор".

Колонки читаются по названию из заголовка, а не по фиксированному
номеру - расположение столбцов в выгрузках вульлиста может меняться.
"""
import csv
import os

HEADER_MARKER = 'Идентификатор'


def read_vullist(vullist_file):
    """
    Возвращает (columns, rows):
      columns - словарь {название столбца: индекс}, взятый из строки заголовков
      rows    - список строк данных (список списков строк), без служебных
                и заголовочных строк
    """
    ext = os.path.splitext(vullist_file)[1].lower()

    if ext in ('.xlsx', '.xlsm'):
        all_rows = _read_xlsx_rows(vullist_file)
    else:
        all_rows = _read_csv_rows(vullist_file)

    header_idx, header_row = _find_header_row(all_rows)
    # В заголовке встречаются повторяющиеся названия столбцов (например,
    # "Идентификатор" - и для BDU в начале, и для CWE в хвосте таблицы),
    # поэтому берём индекс ПЕРВОГО вхождения каждого названия.
    columns = {}
    for i, name in enumerate(header_row):
        if name and name.strip():
            key = name.strip()
            if key not in columns:
                columns[key] = i
    rows = all_rows[header_idx + 1:]
    return columns, rows


def read_vullist_rows(vullist_file):
    """Совместимость: вернуть только список строк данных (без словаря колонок)."""
    _, rows = read_vullist(vullist_file)
    return rows


def find_vullist_file(directory):
    """
    Автоматически находит файл vullist в директории: ищет файлы вида
    "vullist*" с расширением .xlsx/.xlsm/.csv (файлы блокировок вроде
    ".~lock.vullist.xlsx#" не подходят под этот шаблон).

    Приоритет - .xlsx/.xlsm (без проблем с кодировкой), затем .csv.
    Внутри одного типа выбирается самый свежий по дате изменения файл.

    Возвращает путь к файлу или None, если ничего не найдено.
    """
    try:
        entries = os.listdir(directory)
    except OSError:
        return None

    candidates = []
    for name in entries:
        lower = name.lower()
        if not lower.startswith('vullist'):
            continue
        ext = os.path.splitext(lower)[1]
        if ext in ('.xlsx', '.xlsm', '.csv'):
            candidates.append(os.path.join(directory, name))

    if not candidates:
        return None

    def rank(path):
        ext = os.path.splitext(path)[1].lower()
        type_priority = 0 if ext in ('.xlsx', '.xlsm') else 1
        return (type_priority, -os.path.getmtime(path))

    candidates.sort(key=rank)
    return candidates[0]


def _read_csv_rows(vullist_file):
    last_error = None
    for encoding in ('utf-8-sig', 'cp1251'):
        try:
            with open(vullist_file, 'r', encoding=encoding) as f:
                reader = csv.reader(f, delimiter=';')
                return [[cell.strip() for cell in row] for row in reader]
        except UnicodeDecodeError as e:
            last_error = e
    raise last_error


def _read_xlsx_rows(vullist_file):
    from openpyxl import load_workbook

    wb = load_workbook(vullist_file, read_only=True, data_only=True)
    try:
        ws = wb.active
        return [
            ['' if cell is None else str(cell).strip() for cell in row]
            for row in ws.iter_rows(values_only=True)
        ]
    finally:
        wb.close()


def _find_header_row(rows):
    for i, row in enumerate(rows):
        if row and row[0].strip() == HEADER_MARKER:
            return i, row
    # Запасной вариант, если маркер не найден - считаем первую строку заголовком
    return 0, (rows[0] if rows else [])
