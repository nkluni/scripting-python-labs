Лабораторна робота №2 — Розробка консольних утиліт для задач кібербезпеки

Варіант 5: Сканер доступності мережевих сервісів та перевірка портів.


Структура 

labs/lab02/
├── __init__.py
├── main.py        # команди demo та analyze
├── task1.py       # User, Admin, Session, AuditRecord, AuditLog,    
UserAccount
├── task2.py       # сканер доступності (варіант 5)
├── README.md
└── data/
    └── data_v05/
        └── targets.json   # вхідні дані 
        └── scan_results.csv 


Приклади запуску команд:
pip install -r requirements.txt

Завдання 1 (Модель користувача й облікового запису)
python -m labs.lab02.main demo

Завдання 2 (Консульна утилта: Сканер допустимості мережевих сервісів та перевіркка портів)
python -m labs.lab02.main analyze --targets labs/lab02/data/data_v05/targets.json --timeout 1 --out-csv labs/lab02/data/data_v05/scan_results.csv
python -m labs.lab02.main analyze --targets labs/lab02/data/data_v05/targets.json --verbose

Параметри CLI
--target - обов'язковий, шлях до JSON/CSV зі списком цілей
--timeout - таймаут з'єднання в секундах
--out-csv - файл для CSV-звіту
--verbose - докладний лог рівня DEBUG

Поведінка при помилках
-Файл не знайдено, непідтримуваний формат або некоректний JSON: повідомлення [ERROR], код завершення 2.
-Некоректний хост або порт (1–65535): запис отримує статус INVALID, з'єднання не виконується, сканування триває.
-Таймаут, відмова в з'єднанні, помилка DNS: статус OFFLINE із поясненням у колонці Notes.
-Не вдалося записати CSV: [ERROR], код завершення 2.
Неправильний --timeout (нечисло або ≤ 0): помилка argparse.

Перевірка коду
ruff check .
ruff format --check .