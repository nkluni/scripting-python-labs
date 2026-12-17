import argparse
import json
import sys
from pathlib import Path

import pandas as pd

from labs.lab05.analysis import analyze, clean_records
from labs.lab05.parsing import parse_page
from shared.student import VARIANT_NUMBER

PAGES = ("page_1.html", "page_2.html")
# Варіант 5: y - пропонована зарплата, тис. грн.
THRESHOLDS = {5: 50}


class PipelineError(Exception):
    pass


def read_records(input_dir: Path) -> pd.DataFrame:
    records = []
    for name in PAGES:
        path = input_dir / name
        try:
            html = path.read_text(encoding="utf-8")
        except UnicodeDecodeError as error:
            raise PipelineError(f"файл не в кодуванні UTF-8: {path}") from error
        except OSError as error:
            raise PipelineError(
                f"не вдалося прочитати файл {path}: {error.strerror}"
            ) from error
        try:
            records.extend(parse_page(html, name))
        except ValueError as error:
            raise PipelineError(
                f"неправильна структура сторінки {path}: {error}"
            ) from error
    return pd.DataFrame(records)


def check_output_dir(output_dir: Path) -> None:
    try:
        if not output_dir.exists():
            return
        if not output_dir.is_dir():
            raise PipelineError(f"це не каталог: {output_dir}")
        if any(output_dir.iterdir()):
            raise PipelineError(
                f"каталог результатів непорожній: {output_dir}. "
                "Вкажіть новий або порожній каталог"
            )
    except OSError as error:
        raise PipelineError(
            f"немає доступу до каталогу {output_dir}: {error.strerror}"
        ) from error


def write_results(
    output_dir: Path, tables: dict[str, pd.DataFrame], summary: dict
) -> None:
    summary_text = json.dumps(summary, ensure_ascii=False, indent=2, allow_nan=False)
    try:
        output_dir.mkdir(parents=True, exist_ok=True)
        for name, table in tables.items():
            table.to_csv(
                output_dir / name,
                index=False,
                encoding="utf-8",
                date_format="%Y-%m-%d",
            )
        (output_dir / "summary.json").write_text(summary_text + "\n", encoding="utf-8")
    except OSError as error:
        raise PipelineError(
            f"запис не вдався, результат у {output_dir} неповний: "
            f"{error.strerror or error}"
        ) from error


def run(input_dir: Path, output_dir: Path) -> dict:
    if VARIANT_NUMBER not in THRESHOLDS:
        raise PipelineError(
            f"немає налаштувань для варіанта {VARIANT_NUMBER} "
            "(перевірте shared/student.py)"
        )
    check_output_dir(output_dir)
    raw = read_records(input_dir)
    clean, rejected, quality = clean_records(raw)
    if clean.empty:
        raise PipelineError(f"немає придатних рядків у даних {input_dir}")
    try:
        groups, summary = analyze(
            clean, quality, VARIANT_NUMBER, THRESHOLDS[VARIANT_NUMBER]
        )
    except ValueError as error:
        raise PipelineError(
            f"помилка обчислення для даних {input_dir}: {error}"
        ) from error

    tables = {
        "clean.csv": clean,
        "rejected.csv": rejected,
        "group_summary.csv": groups,
    }
    write_results(output_dir, tables, summary)
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Аналіз HTML-сторінок ЛР №5")
    parser.add_argument("--input-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args(argv)

    try:
        summary = run(args.input_dir, args.output_dir)
    except PipelineError as error:
        print(f"Помилка: {error}", file=sys.stderr)
        return 1

    for name, value in summary["quality"].items():
        print(f"{name}: {value}")
    print(f"Готово. Результати збережено в {args.output_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
