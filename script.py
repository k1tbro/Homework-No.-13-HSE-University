# ----------------------------------------------------------------------
# Скрипт для сканирования файла на VirusTotal Public API v3
# Полностью исправлено под структуру vt-py (WhistleBlowerDict)
#
# Установка:
#   pip install vt-py
#
# Запуск:
#   python script.py 1.exe
#
# Ключ: export VT_API_KEY="твой_ключ"  (лучше всего)
# ----------------------------------------------------------------------

import os
import sys
import hashlib
import argparse
import vt

def calculate_sha256(file_path):
    sha256_hash = hashlib.sha256()
    with open(file_path, "rb") as f:
        for byte_block in iter(lambda: f.read(4096), b""):
            sha256_hash.update(byte_block)
    return sha256_hash.hexdigest()

def get_api_key():
    api_key = os.environ.get("VT_API_KEY")
    if not api_key:
        api_key = input("Введите ваш VirusTotal API-ключ: ").strip()
        if not api_key:
            raise ValueError("API-ключ не введён!")
    return api_key

def get_existing_analysis_results(client, file_hash):
    """Получает результаты последнего анализа файла по хэшу"""
    try:
        file_obj = client.get_object(f"/files/{file_hash}")
        print("Файл уже есть в VirusTotal. Получаем последний анализ...")
        # last_analysis_results — это WhistleBlowerDict с результатами
        return file_obj.last_analysis_results
    except vt.error.APIError as e:
        if e.code == "NotFoundError":
            return None
        else:
            raise e

def scan_file(client, file_path):
    """Отправляет файл на сканирование и ждёт результат"""
    print(f"Отправка файла на анализ: {file_path}")
    print("Ожидание завершения сканирования... (может занять 1–5 минут)")
    
    with open(file_path, "rb") as f:
        analysis = client.scan_file(f, wait_for_completion=True)
    return analysis.results  # возвращаем dict результатов

def print_results(results):
    """Красивый вывод результатов из WhistleBlowerDict"""
    print("\n" + "═" * 70)
    print("РЕЗУЛЬТАТЫ СКАНИРОВАНИЯ НА VIRUSTOTAL")
    print("═" * 70)
    
    # Считаем статистику вручную из результатов движков
    malicious = 0
    suspicious = 0
    undetected = 0
    harmless = 0
    timeout = 0
    failure = 0
    total = 0

    print("\nДетальные детекты:")
    print("─" * 70)
    for engine, result in results.items():
        total += 1
        category = result.get('category', 'UNKNOWN')
        detection = result.get('result') or '—'
        
        if category == 'malicious':
            malicious += 1
            print(f"{engine:28} : MALICIOUS  → {detection}")
        elif category == 'suspicious':
            suspicious += 1
            print(f"{engine:28} : SUSPICIOUS → {detection}")
        elif category == 'undetected':
            undetected += 1
        elif category == 'harmless':
            harmless += 1
        elif category == 'timeout':
            timeout += 1
        elif category == 'failure':
            failure += 1

    print("\nСтатистика:")
    print(f"  • Malicious:   {malicious:3} 🟥")
    print(f"  • Suspicious:  {suspicious:3} 🟧")
    print(f"  • Undetected:  {undetected:3} 🟩")
    print(f"  • Harmless:    {harmless:3} ✅")
    print(f"  • Timeout:     {timeout:3}")
    print(f"  • Failure:     {failure:3}")
    print(f"  • Total AV:    {total:3}")

    if malicious + suspicious == 0:
        print("\nНет срабатываний — файл чистый по VirusTotal")

def main():
    parser = argparse.ArgumentParser(description="Сканирование файла на VirusTotal")
    parser.add_argument("file", help="Путь к файлу для сканирования")
    args = parser.parse_args()

    file_path = args.file
    if not os.path.isfile(file_path):
        print(f"Файл не найден: {file_path}")
        exit(1)

    api_key = get_api_key()

    print("Инициализация клиента VirusTotal...")
    with vt.Client(api_key) as client:
        file_hash = calculate_sha256(file_path)
        print(f"SHA-256: {file_hash}")

        existing_results = get_existing_analysis_results(client, file_hash)
        if existing_results:
            print_results(existing_results)
        else:
            print("Файл не найден в VirusTotal — отправляем на анализ...")
            results = scan_file(client, file_path)
            print_results(results)

if __name__ == "__main__":
    main()