import re

from vullist_reader import read_vullist, find_vullist_file

COL_ID = 'Идентификатор'
COL_MEASURES = 'Возможные меры по устранению'


def find_se17_links(bdu_cve_list, vullist_file, ver):
    """
    Args:
        bdu_cve_list: список строк в формате "BDU;CVE" (из первого модуля)
        vullist_file: путь к файлу со списком уязвимостей - .csv или .xlsx
    """

    bdu_cve_map = {}
    for line in bdu_cve_list[1:]:  # пропускаем заголовок
        parts = line.strip().split(';')
        if len(parts) >= 2:
            bdu = parts[0].strip()
            cve = parts[1].strip()
            bdu_cve_map[bdu] = cve

    print(f"Загружено BDU из списка: {len(bdu_cve_map)}")

    results = []
    try:
        columns, rows = read_vullist(vullist_file)
        id_col = columns.get(COL_ID, 0)
        measures_col = columns.get(COL_MEASURES, 14)
        needed = max(id_col, measures_col)

        se17_links = {}
        for row in rows:
            if len(row) > needed:
                bdu = row[id_col].strip()
                measures_cell = row[measures_col].strip()

                se17_matches = re.findall(rf'https?://[^\s;]+se{ver}[^\s;]*', measures_cell, re.IGNORECASE)
                if se17_matches:
                    se17_links[bdu] = se17_matches[0]
    except Exception as e:
        print(f"Ошибка при чтении {vullist_file}: {e}")
        return []

    for bdu, cve in bdu_cve_map.items():
        link = se17_links.get(bdu, '-')
        results.append(f"{bdu};{cve};{link}")

    print(f"Найдено ссылок: {sum(1 for r in results if r.split(':')[-1] != '-')}")
    return results

# Для отдельного запуска
if __name__ == "__main__":
    const_dir = "/home/rasulox/Documents/poli/general/const"
    vullist_file = find_vullist_file(const_dir) or input(
        f'Не удалось найти vullist в {const_dir}, укажите путь вручную (.csv или .xlsx)\n'
    ).strip()
    rep_file = "/home/rasulox/Documents/poli/eldablyat/sku_vhr/scanervs/rep_fstec_bdu_cve.csv"
    ver= input('Версия для поиска (по умолчанию se17), ввод вида 17/18\n') or 17

    # Здесь нужно прочитать файл, так как запускаем отдельно
    with open(rep_file, 'r', encoding='utf-8') as f:
        test_data = f.read().splitlines()

    results = find_se17_links(test_data, vullist_file, ver)
    print("Первые 5 результатов:")
    for i, result in enumerate(results[:20], 1):
        print(f"{i}. {result}")
