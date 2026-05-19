import csv
# Импортируем функции из ваших модулей
from prepare import extract_bdu_cve_from_report
from find_links import find_se17_links
from getMD import check_links
from getall import getall

# Пути к файлам
otchpath = input('путь к отчету сканерВС-7(краткий)\n')
vullist_file = "/home/rasulox/Documents/poli/general/const/vullist2.csv"
ver= input('Версия для поиска (по умолчанию se17), ввод вида 17/18\n') or 17


# 1. Получаем список из первого модуля (БЕЗ создания файла)
print("Извлекаем BDU/CVE из отчета...")
bdu_cve_data = extract_bdu_cve_from_report(otchpath)

# 2. Передаем список во второй модуль
print(f"Ищем ссылки с se{ver}...")
results = find_se17_links(bdu_cve_data, vullist_file, ver)

# 3. получаем оперативное обновление
withmd = check_links(results)
###### ГЕТМД ВРОДЕ ГОТОВ, КАК ВЕРНУСЬ НАДО ДОРАБОТАТЬ ОРКЕСТРАТОРкол

withall = getall(vullist_file, withmd)

print(withall)

with open('results.csv', 'w', newline='', encoding='utf-8') as csvfile:
    writer = csv.writer(csvfile, delimiter=';')
    # Записываем данные
    writer.writerows(withall)

# 3. Выводим результаты
'''print("\nПервые 10 результатов:")
for i, result in enumerate(withmd[:20], 1):
    print(f"{i}. {withmd}")

print(f"\nВсего записей: {len(withmd)}")'''
