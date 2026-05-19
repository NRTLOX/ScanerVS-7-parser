import requests
import csv
import re
import json
import os

headers = {
    'User-Agent': 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
    'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8',
    'Accept-Language': 'ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7',
    'Connection': 'keep-alive',
}

CACHE_FILE = 'link_cache.json'

def load_cache():
    if os.path.exists(CACHE_FILE):
        try:
            with open(CACHE_FILE, 'r', encoding='utf-8') as f:
                return json.load(f)
        except:
            return {}
    return {}

def save_cache(cache):
    with open(CACHE_FILE, 'w', encoding='utf-8') as f:
        json.dump(cache, f, ensure_ascii=False, indent=2)

def check_links(bdu_cve_list):
    cache = load_cache()
    cache_hits = 0
    cache_misses = 0
    results = []

    for line in bdu_cve_list:
        parts = line.strip().split(';')
        if len(parts) >= 3:
            bdu = parts[0].strip()
            cve = parts[1].strip()
            link = parts[2].strip()

            if link != '-':
                # Проверяем кеш
                if link in cache:
                    version = cache[link]
                    cache_hits += 1
                    print(f"[CACHE HIT] {link} -> {version}")
                    results.append([bdu, cve, version])
                else:
                    # Парсим ссылку
                    cache_misses += 1
                    try:
                        response = requests.get(link, headers=headers, timeout=10)
                        lines = response.text.splitlines()
                        sixth_line = lines[5] if len(lines) >= 6 else '-'
                        print(f"Шестая строка: {sixth_line}")
                        match = re.search(r'\([^()]*?(\d[^)]*)\)', sixth_line)
                        print(f"Найдено совпадение: {match}")
                        if match:
                            version = match.group(1)
                            print(f"Версия: {version}")
                            cache[link] = version  # Сохраняем в кеш
                            results.append([bdu, cve, version])
                        else:
                            version = "ошибка поиска версии"
                            cache[link] = version
                            results.append([bdu, cve, version])
                    except Exception as e:
                        version = "Ошибка запроса"
                        cache[link] = version
                        results.append([bdu, cve, version])
                        print(f"ОШИБКА: {e}")
            else:
                results.append([bdu, cve, "-"])

    # Сохраняем кеш после обработки
    save_cache(cache)
    print(f"\n=== Статистика кеша ===")
    print(f"Попаданий в кеш: {cache_hits}")
    print(f"Промахов (новых запросов): {cache_misses}")
    print(f"Всего записей в кеше: {len(cache)}")

    return results
'''
# Пример использования
bdu_cve_list = ["BDU:2022-05730;CVE-2022-34721;-", "BDU:2022-05731;CVE-2022-34722;https://wiki.astralinux.ru/pages/viewpage.action?pageId=326857135", "BDU:2022-05731;CVE-2022-34722;https://wiki.astralinux.ru/pages/viewpage.action?pageId=319139257"]
result = check_links(bdu_cve_list)
for item in result:
    print(item)'''
