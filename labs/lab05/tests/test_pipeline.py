import json
from pathlib import Path

import pandas as pd
import pytest

from labs.lab05.analysis import analyze, clean_records, correlate
from labs.lab05.main import main
from labs.lab05.parsing import PageStructureError, parse_page

DATA_DIR = Path(__file__).parents[1] / "data" / "variant_05"

HTML = """
<aside><span class="y">999999</span></aside>
<article class="measurement" data-id="outside"></article>
<main id="measurements">
  <article class="measurement featured" data-id="A-1">
    <time datetime="2026-10-19">Дата</time>
    <span class="group"> group-1 </span>
    <span class="x"> 0 </span>
    <span class="y"> 12,5 </span>
  </article>
</main>
"""


def make_raw(*rows: dict) -> pd.DataFrame:
    default = {
        "source_file": "page_1.html",
        "observed_at": "2026-10-19",
        "group": "group-1",
        "x": "1",
        "y": "10",
    }
    return pd.DataFrame(
        [
            {**default, "card_index": i, "record_id": f"id-{i}", **row}
            for i, row in enumerate(rows, start=1)
        ]
    )


def test_parse_only_cards_inside_container():
    assert parse_page(HTML, "page_1.html") == [
        {
            "source_file": "page_1.html",
            "card_index": 1,
            "record_id": "A-1",
            "observed_at": "2026-10-19",
            "group": "group-1",
            "x": "0",
            "y": "12,5",
        }
    ]


def test_missing_elements_become_empty_strings():
    html = '<main id="measurements"><article class="measurement"></article></main>'
    record = parse_page(html, "page_1.html")[0]
    fields = ("record_id", "observed_at", "group", "x", "y")
    assert [record[field] for field in fields] == [""] * 5


@pytest.mark.parametrize("html", ["<p></p>", '<main id="measurements"></main>'])
def test_wrong_page_structure(html):
    with pytest.raises(PageStructureError):
        parse_page(html, "page_1.html")


def test_clean_decimal_comma_missing_and_wrong_y():
    raw = make_raw({"y": "12,5"}, {"y": "—"}, {"y": ""}, {"y": "abc"})
    clean, rejected, quality = clean_records(raw)

    assert clean["y"].iloc[0] == 12.5
    assert clean["y"].isna().tolist() == [False, True, True]
    assert rejected["y"].tolist() == ["abc"]
    assert "y" in rejected["reason"].iloc[0]
    assert quality["missing_y_count"] == 2


@pytest.mark.parametrize(
    "bad",
    [
        {"record_id": "  "},
        {"observed_at": "2026-02-30"},
        {"observed_at": "20261019"},
        {"group": "group-5"},
        {"x": ""},
        {"x": "-1"},
        {"x": "nan"},
        {"y": "inf"},
        {"y": "1e999"},
    ],
)
def test_bad_rows_are_rejected(bad):
    clean, rejected, _ = clean_records(make_raw({}, bad))
    assert len(clean) == 1
    assert len(rejected) == 1
    assert rejected["reason"].iloc[0] != ""


def test_first_valid_duplicate_is_kept():
    raw = make_raw(
        {"record_id": "same", "y": "abc"},
        {"record_id": "same", "y": "20"},
        {"record_id": "same", "y": "30"},
    )
    clean, _, quality = clean_records(raw)

    assert clean["y"].tolist() == [20]
    assert clean["card_index"].tolist() == [2]
    assert quality["rejected_count"] == 1
    assert quality["duplicate_count"] == 1


def test_control_example():
    raw = make_raw({"x": "1"}, {"x": "2", "y": "—"}, {"x": "3", "y": "30"})
    clean, _, quality = clean_records(raw)
    groups, summary = analyze(clean, quality, variant=5, threshold=30)

    assert groups.to_dict("records") == [
        {
            "group": "group-1",
            "rows": 3,
            "known_y": 2,
            "missing_y": 1,
            "mean_y": pytest.approx(20),
            "median_y": pytest.approx(20),
            "above_count": 1,
        }
    ]
    assert summary["numpy_summary"] == {
        "mean_y": pytest.approx(20),
        "std_y": pytest.approx(10),
    }
    expected = {"pairs": 2, "r": None, "status": "insufficient_data"}
    assert summary["correlation"]["overall"] == expected
    assert summary["correlation"]["by_group"] == {"group-1": expected}


def test_negative_correlation():
    result = correlate(pd.DataFrame({"x": [1, 2, 3], "y": [3, 2, 1]}))
    assert result["status"] == "ok"
    assert result["r"] == pytest.approx(-1)


def test_constant_input():
    result = correlate(pd.DataFrame({"x": [5, 5, 5], "y": [3, 2, 1]}))
    assert result == {"pairs": 3, "r": None, "status": "constant_input"}


def test_all_y_missing():
    clean, _, quality = clean_records(make_raw({"y": ""}, {"y": "—"}))
    groups, summary = analyze(clean, quality, variant=5, threshold=50)
    assert groups["mean_y"].isna().all()
    assert groups["above_count"].tolist() == [0]
    assert summary["numpy_summary"] == {"mean_y": None, "std_y": None}


def test_full_run(tmp_path, capsys):
    output = tmp_path / "run"
    args = ["--input-dir", str(DATA_DIR), "--output-dir", str(output)]
    assert main(args) == 0
    assert {path.name for path in output.iterdir()} == {
        "clean.csv",
        "rejected.csv",
        "group_summary.csv",
        "summary.json",
    }

    summary = json.loads((output / "summary.json").read_text("utf-8"))
    assert summary["quality"] == {
        "raw_count": 40,
        "rejected_count": 4,
        "duplicate_count": 2,
        "clean_count": 34,
        "missing_y_count": 2,
    }
    correlation = summary["correlation"]
    assert correlation["overall"]["pairs"] == 32
    assert correlation["by_group"]["group-4"]["status"] == "constant_input"
    groups = pd.read_csv(output / "group_summary.csv")
    assert groups["rows"].tolist() == [9, 9, 8, 8]
    assert groups["known_y"].tolist() == [8, 8, 8, 8]

    # Повторний запуск не перезаписує попередні результати.
    assert main(args) == 1
    assert "непорожній" in capsys.readouterr().err


def test_input_errors(tmp_path, capsys):
    output = tmp_path / "run"
    args = ["--input-dir", str(tmp_path), "--output-dir", str(output)]
    assert main(args) == 1
    assert "page_1.html" in capsys.readouterr().err

    (tmp_path / "page_1.html").write_bytes(b"\xff\xfe\xff")
    assert main(args) == 1
    assert "UTF-8" in capsys.readouterr().err
    assert not output.exists()
