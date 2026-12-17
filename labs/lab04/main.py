import argparse
import json
import re
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import requests

from labs.lab04 import analysis, api_client
from shared.student import VARIANT_NUMBER

EXIT_OK = 0
EXIT_DATA_ERROR = 1
EXIT_USAGE_ERROR = 2


def _cve_id(value: str) -> str:
    if not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", value):
        raise argparse.ArgumentTypeError("очікується формат CVE-2021-44228")
    return value


def _parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Аналіз запису CVE з NVD")
    parser.add_argument("--cve", required=True, type=_cve_id, help="ідентифікатор CVE")
    parser.add_argument("--input", type=Path, help="локальний JSON-файл замість мережі")
    return parser.parse_args(argv)


def _fail(message: str, code: int = EXIT_DATA_ERROR) -> int:
    print(f"Помилка: {message}", file=sys.stderr)
    return code


def load_response(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def main(argv: Sequence[str] | None = None) -> int:
    if type(VARIANT_NUMBER) is not int or not 1 <= VARIANT_NUMBER <= 15:
        return _fail("номер варіанта має бути цілим числом 1-15", EXIT_USAGE_ERROR)
    args = _parse_args(argv)

    # Крок 1. Отримати дані: з файла або з мережі.
    if args.input is not None:
        try:
            payload = load_response(args.input)
        except OSError:
            return _fail("не вдалося прочитати вхідний файл")
        except ValueError:  # неправильний JSON або кодування
            return _fail("вхідний файл не є коректним UTF-8 JSON")
    else:
        try:
            payload = api_client.fetch_response(args.cve)
        except requests.HTTPError as error:
            status = (
                "невідомий" if error.response is None else error.response.status_code
            )
            return _fail(f"сервіс NVD повернув HTTP-статус {status}")
        except requests.Timeout:
            return _fail("час очікування відповіді NVD вичерпано")
        except requests.ConnectionError:
            return _fail("не вдалося з'єднатися з NVD")
        except requests.exceptions.JSONDecodeError:
            return _fail("відповідь NVD не є коректним JSON")
        except (requests.RequestException, UnicodeError):
            return _fail("не вдалося виконати запит до NVD")

    # Крок 2. Перевірити дані та застосувати правило варіанта.
    try:
        record = analysis.extract_record(payload, args.cve)
        report = analysis.build_report(record, args.cve, VARIANT_NUMBER)
    except ValueError as error:
        return _fail(f"некоректні дані NVD: {error}")

    print(json.dumps(report, ensure_ascii=False, indent=2))
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
