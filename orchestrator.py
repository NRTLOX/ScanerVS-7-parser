"""
CLI парсера.

Без аргументов работает как раньше - задаёт вопросы.
С аргументами - без единого вопроса (для скриптов/пайплайнов):

    python orchestrator.py --report otchet.txt --ver 17 --out results.csv
"""
import argparse
import sys

from pipeline import resolve_vullist, run, write_csv


def parse_args():
    p = argparse.ArgumentParser(description='Парсер отчётов СканерВС-7')
    p.add_argument('--report', help='путь к отчёту СканерВС-7 (краткий)')
    p.add_argument('--vullist', help='файл vullist или папка с ним (по умолчанию VULLIST_PATH/VULLIST_DIR или const-папка)')
    p.add_argument('--ver', type=int, choices=(17, 18), help='версия Astra для поиска ссылок (по умолчанию 17)')
    p.add_argument('--verbose', action='store_true', help='писать причину в ячейку версии, если версия не найдена')
    p.add_argument('--out', default='results.csv', help='куда сохранить результат (по умолчанию results.csv)')
    return p.parse_args()


def ask_missing(args):
    """Интерактивный режим: спрашиваем то, что не передали аргументами."""
    if not args.report:
        args.report = input('путь к отчету сканерВС-7(краткий)\n').strip()

    if args.ver is None:
        args.ver = int(input('Версия для поиска (по умолчанию se17), ввод вида 17/18\n') or 17)

    if not args.verbose:
        answer = input(
            'Если версия не найдена, писать причину в ячейку версии '
            '(нет ссылки на Astra Wiki / версия не нашлась на странице + сама ссылка)? (y/N)\n'
        ).strip().lower()
        args.verbose = answer in ('y', 'yes', 'д', 'да')


def main():
    args = parse_args()
    interactive = args.report is None
    if interactive:
        ask_missing(args)
    elif args.ver is None:
        args.ver = 17

    vullist_file = resolve_vullist(args.vullist)
    if not vullist_file and interactive:
        vullist_file = input('Не удалось найти vullist, укажите путь вручную (.csv или .xlsx)\n').strip()
    if not vullist_file:
        print('Не найден vullist: укажите --vullist или VULLIST_PATH/VULLIST_DIR', file=sys.stderr)
        return 2
    print(f'Найден vullist: {vullist_file}')

    rows = run(args.report, vullist_file, ver=args.ver, verbose=args.verbose)
    write_csv(rows, args.out)
    print(f'Готово: {len(rows)} строк -> {args.out}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
