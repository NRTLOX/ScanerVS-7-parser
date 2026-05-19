import csv
import re

def getall(vullist_file, input):
    vullist_dict = {}
    with open(vullist_file, 'r', encoding='utf-8') as f:
        reader = csv.reader(f, delimiter=';')
        next(reader)  # Пропускаем заголовок
        
        for row in reader:
            if len(row) >= 5:  # Убеждаемся, что есть все необходимые столбцы
                bdu = row[0].strip()  # Идентификатор
                description = row[1].strip()  # Описание уязвимости
                severity = row[2].strip()  # Уровень опасности
                first_word = severity.split()[0] if severity else ""
                # Меры по устранению - row[3] если нужно
                # Идентификаторы других систем - row[4] если нужно
                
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


