import csv
import re
# Импортируем функции из ваших модулей
from prepare import extract_bdu_cve_from_report
from find_links import find_se17_links
from getMD import check_links
from getall import getall
from vullist_reader import find_vullist_file

# Пути к файлам
otchpath = input('путь к отчету сканерВС-7(краткий)\n')

const_dir = "/home/rasulox/Documents/poli/general/const"
vullist_file = find_vullist_file(const_dir)
if vullist_file:
    print(f'Найден vullist: {vullist_file}')
else:
    vullist_file = input(f'Не удалось найти vullist в {const_dir}, укажите путь вручную (.csv или .xlsx)\n').strip()

ver= input('Версия для поиска (по умолчанию se17), ввод вида 17/18\n') or 17

verbose_input = input(
    'Если версия не найдена, писать причину в ячейку версии '
    '(нет ссылки на Astra Wiki / версия не нашлась на странице + сама ссылка)? (y/N)\n'
).strip().lower()
verbose_errors = verbose_input in ('y', 'yes', 'д', 'да')


# 1. Получаем список из первого модуля (БЕЗ создания файла)
print("Извлекаем BDU/CVE из отчета...")
bdu_cve_data = extract_bdu_cve_from_report(otchpath)

# 2. Передаем список во второй модуль
print(f"Ищем ссылки с se{ver}...")
results = find_se17_links(bdu_cve_data, vullist_file, ver)

# 3. получаем оперативное обновление
withmd = check_links(results, verbose=verbose_errors)
###### ГЕТМД ВРОДЕ ГОТОВ, КАК ВЕРНУСЬ НАДО ДОРАБОТАТЬ ОРКЕСТРАТОРкол

withall = getall(vullist_file, withmd)

print(withall)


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


# Столбец с версией/обновлением - третий (индекс 2): [bdu, cve, version, description, severity]
withall_safe = [
    row[:2] + [_excel_safe_version(row[2])] + row[3:] if len(row) > 2 else row
    for row in withall
]

with open('results.csv', 'w', newline='', encoding='utf-8-sig') as csvfile:
    writer = csv.writer(csvfile, delimiter=';')
    # Записываем данные
    writer.writerows(withall_safe)

# 3. Выводим результаты
'''print("\nПервые 10 результатов:")
for i, result in enumerate(withmd[:20], 1):
    print(f"{i}. {withmd}")

print(f"\nВсего записей: {len(withmd)}")'''
