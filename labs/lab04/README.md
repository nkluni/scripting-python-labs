# Лабораторна робота №4

Консольна утиліта отримує запис про вразливість із NVD CVE API 2.0 або з
локального JSON-файла, перевіряє дані, застосовує правило варіанта та друкує
JSON-звіт.

## Варіант 5

Правило: `baseScore >= 7.0` і `confidentialityImpact == "HIGH"`.

`confidentialityImpact` — метрика CVSS v3.1, що описує вплив вразливості на
конфіденційність даних. Номер варіанта задано у `shared/student.py`:

```python
VARIANT_NUMBER = 5
```

## Встановлення

Потрібен Python 3.12 або новіший. Усі команди виконуйте з кореня репозиторію.

Windows (PowerShell):

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

Linux або macOS:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Запуск

Локальний режим, без інтернету:

```
python -m labs.lab04.main --cve CVE-2099-10001 --input labs/lab04/data/nvd_sample.json
```

`CVE-2099-10001` — штучний запис лише для перевірки. Очікуваний стан: `review`.

Запит до NVD:

```
python -m labs.lab04.main --cve CVE-2021-44228
```

Ключ API необов'язковий. Якщо він є, задайте його у змінній середовища
`NVD_API_KEY`. Не зберігайте ключ у файлах проєкту.

## Формат звіту

| Ключ | Значення |
|---|---|
| `cve_id` | Запитаний ідентифікатор |
| `variant` | Номер варіанта |
| `description` | Англійський опис або `null` |
| `vuln_status` | Статус NVD або `null` |
| `cvss_version` | `"3.1"` або `null` |
| `score` | Вибрана оцінка або `null` |
| `score_source` | Джерело оцінки або `null` |
| `vector` | Вектор CVSS або `null` |
| `rule` | Правило: `threshold`, `field`, `expected` |
| `observed` | Фактичне значення поля правила або `null` |
| `decision` | Рішення |

Значення `decision`:

| Стан | Коли |
|---|---|
| `not_found` | Запис не знайдено |
| `rejected` | Запис має статус `Rejected` |
| `insufficient_data` | Немає статусу, оцінки v3.1 або потрібного поля |
| `review` | Обидві умови правила виконано |
| `other` | Даних достатньо, але правило не виконано |

Стани `other` та `insufficient_data` не означають, що вразливість безпечна.

## Коди завершення

| Код | Значення |
|---|---|
| `0` | Звіт сформовано |
| `1` | Помилка отримання, читання або перевірки даних |
| `2` | Неправильні аргументи або номер варіанта |

## Перевірка

```
python -m pytest labs/lab04/tests -q
ruff check labs/lab04
ruff format --check labs/lab04
```