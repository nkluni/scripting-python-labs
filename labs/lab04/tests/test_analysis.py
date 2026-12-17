import copy

import pytest

from labs.lab04.analysis import build_report, extract_record

CVE_ID = "CVE-2099-10001"
VARIANT = 5
FIELD = "confidentialityImpact"


def analyze(payload):
    return build_report(extract_record(payload, CVE_ID), CVE_ID, VARIANT)


def test_sample_gives_full_report(payload):
    assert analyze(payload) == {
        "cve_id": CVE_ID,
        "variant": 5,
        "description": "Synthetic vulnerability for offline API testing.",
        "vuln_status": "Analyzed",
        "cvss_version": "3.1",
        "score": 9.8,
        "score_source": "nvd@nist.gov",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "rule": {"threshold": 7.0, "field": FIELD, "expected": "HIGH"},
        "observed": "HIGH",
        "decision": "review",
    }


@pytest.mark.parametrize(
    "score, impact, expected",
    [
        (6.9, "HIGH", "other"),  # нижче порога
        (7.0, "HIGH", "review"),  # рівно на порозі
        (7.1, "HIGH", "review"),  # вище порога
        (9.8, "LOW", "other"),  # висока оцінка, але інша ознака
        (9.8, "NONE", "other"),
    ],
)
def test_rule_decision(payload, cvss_data, score, impact, expected):
    cvss_data["baseScore"] = score
    cvss_data[FIELD] = impact
    assert analyze(payload)["decision"] == expected


@pytest.mark.parametrize(
    "variant, expected",
    [(number, "review") for number in range(1, 8)]
    + [(number, "other") for number in range(8, 16)],
)
def test_sample_for_every_variant(payload, variant, expected):
    record = extract_record(payload, CVE_ID)
    assert build_report(record, CVE_ID, variant)["decision"] == expected


def test_not_found():
    report = analyze({"vulnerabilities": []})
    assert report == {
        "cve_id": CVE_ID,
        "variant": 5,
        "description": None,
        "vuln_status": None,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "rule": {"threshold": 7.0, "field": FIELD, "expected": "HIGH"},
        "observed": None,
        "decision": "not_found",
    }


def test_rejected_ignores_high_score(payload, cve):
    cve["vulnStatus"] = "Rejected"
    report = analyze(payload)
    assert report["decision"] == "rejected"
    assert report["vuln_status"] == "Rejected"
    assert report["description"] is not None
    assert report["score"] is None
    assert report["observed"] is None


def test_missing_status(payload, cve):
    del cve["vulnStatus"]
    report = analyze(payload)
    assert report["decision"] == "insufficient_data"
    assert report["score"] is None


@pytest.mark.parametrize("metrics", [None, {}, {"cvssMetricV31": []}])
def test_missing_score(payload, cve, metrics):
    if metrics is None:
        del cve["metrics"]
    else:
        cve["metrics"] = metrics
    report = analyze(payload)
    assert report["decision"] == "insufficient_data"
    assert report["score"] is None


def test_missing_rule_field(payload, cvss_data):
    del cvss_data[FIELD]
    report = analyze(payload)
    assert report["decision"] == "insufficient_data"
    assert report["score"] == 9.8
    assert report["observed"] is None


@pytest.mark.parametrize("value", [None, "high", "CRITICAL", 1, ["HIGH"]])
def test_invalid_rule_field(payload, cvss_data, value):
    cvss_data[FIELD] = value
    with pytest.raises(ValueError):
        analyze(payload)


@pytest.mark.parametrize(
    "score", ["9.8", True, None, -0.1, 10.1, float("nan"), float("inf")]
)
def test_invalid_score(payload, cvss_data, score):
    cvss_data["baseScore"] = score
    with pytest.raises(ValueError):
        analyze(payload)


@pytest.mark.parametrize("score, expected", [(0, "other"), (10, "review")])
def test_score_range_limits_are_valid(payload, cvss_data, score, expected):
    cvss_data["baseScore"] = score
    assert analyze(payload)["decision"] == expected


def test_primary_has_priority_over_secondary(payload, cve):
    entries = cve["metrics"]["cvssMetricV31"]
    secondary = copy.deepcopy(entries[0])
    secondary["type"] = "Secondary"
    secondary["source"] = "other@example.com"
    secondary["cvssData"]["baseScore"] = 5.0
    entries.insert(0, secondary)
    report = analyze(payload)
    assert report["score"] == 9.8
    assert report["score_source"] == "nvd@nist.gov"


def test_first_score_is_used_without_primary(payload, cve):
    entries = cve["metrics"]["cvssMetricV31"]
    entries[0]["type"] = "Secondary"
    second = copy.deepcopy(entries[0])
    second["cvssData"]["baseScore"] = 5.0
    entries.append(second)
    assert analyze(payload)["score"] == 9.8


@pytest.mark.parametrize(
    "bad_payload",
    [
        [],
        {},
        {"vulnerabilities": None},
        {"vulnerabilities": [{}]},
        {"vulnerabilities": [{"cve": {"id": "CVE-2099-99999"}}]},
        {"vulnerabilities": [{"cve": {"id": CVE_ID}}, {"cve": {"id": CVE_ID}}]},
    ],
)
def test_invalid_structure(bad_payload):
    with pytest.raises(ValueError):
        extract_record(bad_payload, CVE_ID)


@pytest.mark.parametrize(
    "key, value",
    [
        ("vulnStatus", ""),
        ("vulnStatus", None),
        ("descriptions", None),
        ("descriptions", [{"lang": "en"}]),
        ("metrics", None),
        ("metrics", {"cvssMetricV31": None}),
        ("metrics", {"cvssMetricV31": ["text"]}),
        ("metrics", {"cvssMetricV31": [{"type": "Primary"}]}),
    ],
)
def test_invalid_record_fields(payload, cve, key, value):
    cve[key] = value
    with pytest.raises(ValueError):
        extract_record(payload, CVE_ID)


@pytest.mark.parametrize(
    "key, value", [("version", "3.0"), ("version", None), ("vectorString", "")]
)
def test_invalid_cvss_text(payload, cvss_data, key, value):
    cvss_data[key] = value
    with pytest.raises(ValueError):
        extract_record(payload, CVE_ID)


def test_first_english_description_is_used(payload, cve):
    cve["descriptions"] = [
        {"lang": "es", "value": "Hola"},
        {"lang": "en", "value": " "},
        {"lang": "en", "value": "First"},
        {"lang": "en", "value": "Second"},
    ]
    assert analyze(payload)["description"] == "First"


def test_payload_is_not_changed(payload):
    original = copy.deepcopy(payload)
    analyze(payload)
    assert payload == original
