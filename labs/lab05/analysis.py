import re
from datetime import date
from typing import Any

import numpy as np
import pandas as pd
from scipy import stats

GROUPS = ("group-1", "group-2", "group-3", "group-4")
MISSING_Y = ("", "—")
MIN_PAIRS = 3

DATE_PATTERN = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
NUMBER_PATTERN = r"[+-]?(?:[0-9]+[.,]?[0-9]*|[.,][0-9]+)(?:[eE][+-]?[0-9]+)?"


class CalculationError(ValueError):
    pass


def is_valid_date(text: str) -> bool:
    if DATE_PATTERN.fullmatch(text) is None:
        return False
    try:
        date.fromisoformat(text)
    except ValueError:
        return False
    return True


def to_number(column: pd.Series) -> pd.Series:
    text = column.str.strip()
    text = text.where(text.str.fullmatch(NUMBER_PATTERN), "")
    numbers = pd.to_numeric(
        text.str.replace(",", ".", regex=False), errors="coerce"
    ).astype(float)
    return numbers.where(np.isfinite(numbers) & (numbers >= 0))


def clean_records(
    raw: pd.DataFrame,
) -> tuple[pd.DataFrame, pd.DataFrame, dict[str, int]]:
    """Повертає чисті рядки, відхилені рядки та показники якості."""
    record_id = raw["record_id"].str.strip()
    x = to_number(raw["x"])
    y = to_number(raw["y"])
    # Дозволений пропуск визначаємо за текстом, до перетворення на число.
    y_is_missing = raw["y"].str.strip().isin(MISSING_Y)

    checks = [
        (record_id == "", "Порожній record_id"),
        (
            ~raw["observed_at"].map(is_valid_date).astype(bool),
            "Некоректна дата observed_at (очікується YYYY-MM-DD)",
        ),
        (~raw["group"].isin(GROUPS), "Невідома група"),
        (x.isna(), "Некоректне або від'ємне значення x"),
        (y.isna() & ~y_is_missing, "Некоректне або від'ємне значення y"),
    ]
    reason = pd.Series("", index=raw.index, dtype=object)
    for is_bad, message in checks:
        # Записуємо лише першу знайдену причину.
        reason = reason.mask(is_bad & (reason == ""), message)

    is_rejected = reason != ""
    rejected = raw[is_rejected].assign(reason=reason[is_rejected])

    valid = raw.assign(record_id=record_id, x=x, y=y)[~is_rejected]
    clean = valid.drop_duplicates(subset="record_id", keep="first")
    clean = clean.reset_index(drop=True)
    clean["observed_at"] = clean["observed_at"].astype("datetime64[s]")

    quality = {
        "raw_count": len(raw),
        "rejected_count": len(rejected),
        "duplicate_count": len(valid) - len(clean),
        "clean_count": len(clean),
        "missing_y_count": int(clean["y"].isna().sum()),
    }
    return clean, rejected.reset_index(drop=True), quality


def summarize_groups(clean: pd.DataFrame, threshold: float) -> pd.DataFrame:
    # Порівняння NaN >= threshold дає False, тому пропуски не рахуються.
    table = clean.assign(is_above=clean["y"] >= threshold)
    summary = (
        table.groupby("group", sort=True)
        .agg(
            rows=("y", "size"),
            known_y=("y", "count"),
            mean_y=("y", "mean"),
            median_y=("y", "median"),
            above_count=("is_above", "sum"),
        )
        .reset_index()
    )
    summary.insert(3, "missing_y", summary["rows"] - summary["known_y"])
    return summary


def describe_y(y: pd.Series) -> dict[str, float | None]:
    """Обчислює середнє та стандартне відхилення відомих y."""
    values = y.dropna().to_numpy(dtype=float)
    if values.size == 0:
        return {"mean_y": None, "std_y": None}
    with np.errstate(all="ignore"):
        mean = float(np.mean(values))
        std = float(np.std(values, ddof=0))
    if not (np.isfinite(mean) and np.isfinite(std)):
        raise CalculationError()
    return {"mean_y": mean, "std_y": std}


def correlate(table: pd.DataFrame) -> dict[str, Any]:
    # dropna прибирає рядок цілком, тому x та y лишаються парою.
    pairs = table[["x", "y"]].dropna()
    count = len(pairs)
    if count < MIN_PAIRS:
        return {"pairs": count, "r": None, "status": "insufficient_data"}
    if pairs["x"].nunique() == 1 or pairs["y"].nunique() == 1:
        return {"pairs": count, "r": None, "status": "constant_input"}

    with np.errstate(all="ignore"):
        r = float(stats.pearsonr(pairs["x"], pairs["y"]).statistic)
    if not np.isfinite(r):
        raise CalculationError("коефіцієнт кореляції не є скінченним числом")
    return {"pairs": count, "r": r, "status": "ok"}


def analyze(
    clean: pd.DataFrame,
    quality: dict[str, int],
    variant: int,
    threshold: float,
) -> tuple[pd.DataFrame, dict[str, Any]]:
    summary = {
        "variant": variant,
        "threshold": threshold,
        "quality": quality,
        "numpy_summary": describe_y(clean["y"]),
        "correlation": {
            "overall": correlate(clean),
            "by_group": {
                str(name): correlate(rows)
                for name, rows in clean.groupby("group", sort=True)
            },
        },
    }
    return summarize_groups(clean, threshold), summary
