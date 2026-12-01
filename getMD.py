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

# Путь к кешу можно переопределить через окружение - в контейнере он
# должен лежать на постоянном томе, а не в рабочей директории.
CACHE_FILE = os.environ.get('LINK_CACHE_FILE', 'link_cache.json')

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

def _format_version(raw_version, link, verbose):
    """
    Превращает "сырой" результат (версию либо код ошибки) в то, что
    попадёт в итоговую ячейку. При verbose=False сохраняется старое
    поведение ("-", "ошибка поиска версии", "Ошибка запроса"). При
    verbose=True вместо кода ошибки подставляется причина + сама ссылка,
    чтобы можно было сразу проверить её руками.
    """
    if not verbose:
        return raw_version
    if raw_version == "ошибка поиска версии":
        return f"Версия не найдена на странице: {link}"
    if raw_version == "Ошибка запроса":
        return f"Ошибка запроса к странице: {link}"
    return raw_version


def check_links(bdu_cve_list, verbose=False):
    """
    Args:
        bdu_cve_list: список строк "BDU;CVE;ссылка_или_-"
        verbose: если True - когда версия не найдена, в ячейку версии
                 пишется причина (нет ссылки на Astra Wiki / ссылка есть,
                 но версия на странице не нашлась) вместе с самой ссылкой.
                 Если False - как раньше, просто "-" или код ошибки.
    """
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

            if link == '-':
                version = "Нет ссылки на Astra Wiki" if verbose else "-"
                results.append([bdu, cve, version])
                continue

            # Проверяем кеш
            if link in cache:
                raw_version = cache[link]
                cache_hits += 1
                print(f"[CACHE HIT] {link} -> {raw_version}")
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
                        raw_version = match.group(1)
                        print(f"Версия: {raw_version}")
                    else:
                        raw_version = "ошибка поиска версии"
                except Exception as e:
                    raw_version = "Ошибка запроса"
                    print(f"ОШИБКА: {e}")

                cache[link] = raw_version  # Сохраняем в кеш "сырой" результат

            results.append([bdu, cve, _format_version(raw_version, link, verbose)])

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
