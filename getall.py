from vullist_reader import read_vullist

# Названия столбцов ищем по заголовку, а не по фиксированному номеру -
# так функция работает и с .csv, и с .xlsx, даже если порядок столбцов
# в очередной выгрузке немного поменяется.
COL_ID = 'Идентификатор'
COL_DESCRIPTION = 'Описание уязвимости'
COL_SEVERITY = 'Уровень опасности уязвимости'


def getall(vullist_file, input):
    columns, rows = read_vullist(vullist_file)

    id_col = columns.get(COL_ID, 0)
    desc_col = columns.get(COL_DESCRIPTION, 2)
    sev_col = columns.get(COL_SEVERITY, 13)
    needed = max(id_col, desc_col, sev_col)

    vullist_dict = {}
    for row in rows:
        if len(row) > needed:  # Убеждаемся, что есть все необходимые столбцы
            bdu = row[id_col].strip()  # Идентификатор
            description = row[desc_col].strip()  # Описание уязвимости
            severity = row[sev_col].strip()  # Уровень опасности
            first_word = severity.split()[0] if severity else ""

            vullist_dict[bdu] = {
                'description': description,
                'severity': first_word
            }

    # 2. Обогащаем input
    enriched_results = []

    for result_row in input:
        if len(result_row) >= 3:
            bdu = result_row[0]
            cve = result_row[1]
            version = result_row[2]

            # Ищем информацию в словаре
            if bdu in vullist_dict:
                description = vullist_dict[bdu]['description']
                severity = vullist_dict[bdu]['severity']
            else:
                description = "Не найдено в vullist"
                severity = "Не найдено"

            # Добавляем обогащенную строку
            enriched_row = [bdu, cve, version, description, severity]
            enriched_results.append(enriched_row)

    return enriched_results
