import re
import os

def extract_bdu_cve_from_report(otchpath):
    with open(otchpath, 'r', encoding='utf-8') as file:
        content = file.read()
    
    lines = content.split('\n')
    result = ["BDU;CVE"]
    
    for i, line in enumerate(lines):
        if 'BDU:' in line:
            bdu_match = re.search(r'BDU:\d{4}-\d+', line)
            if bdu_match:
                bdu = bdu_match.group()
                
                cves = []
                for j in range(1, 6):
                    if i+j < len(lines):
                        cve_matches = re.findall(r'CVE-\d{4}-\d+', lines[i+j])
                        cves.extend(cve_matches)
                
                if cves:
                    result.append(f"{bdu};{', '.join(set(cves))}")
                else:
                    result.append(f"{bdu};-")
    
    print(f'Найдено записей BDU: {len(result)-1}')
    return result

# Для отдельного запуска
if __name__ == "__main__":
    otchpath = input('путь к отчету сканерВС-7(краткий)\n')
    data = extract_bdu_cve_from_report(otchpath)
    print(data[:5])  # покажем первые 5