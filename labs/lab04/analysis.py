import math
from typing import Any

ALLOWED_FIELD_VALUES: dict[str, set[str]] = {
    "attackVector": {"NETWORK", "ADJACENT_NETWORK", "LOCAL", "PHYSICAL"},
    "attackComplexity": {"LOW", "HIGH"},
    "privilegesRequired": {"NONE", "LOW", "HIGH"},
    "userInteraction": {"NONE", "REQUIRED"},
    "scope": {"UNCHANGED", "CHANGED"},
    "confidentialityImpact": {"NONE", "LOW", "HIGH"},
    "integrityImpact": {"NONE", "LOW", "HIGH"},
    "availabilityImpact": {"NONE", "LOW", "HIGH"},
}

VARIANT_RULES: dict[int, tuple[float, str, str]] = {
    1: (7.0, "attackVector", "NETWORK"),
    2: (8.0, "attackComplexity", "LOW"),
    3: (7.0, "privilegesRequired", "NONE"),
    4: (8.0, "userInteraction", "NONE"),
    5: (7.0, "confidentialityImpact", "HIGH"),
    6: (7.0, "integrityImpact", "HIGH"),
    7: (7.0, "availabilityImpact", "HIGH"),
    8: (9.0, "scope", "CHANGED"),
    9: (5.0, "attackVector", "LOCAL"),
    10: (6.0, "privilegesRequired", "LOW"),
    11: (6.0, "userInteraction", "REQUIRED"),
    12: (6.0, "confidentialityImpact", "LOW"),
    13: (6.0, "integrityImpact", "LOW"),
    14: (6.0, "availabilityImpact", "LOW"),
    15: (8.0, "attackComplexity", "HIGH"),
}


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def _extract_description(cve: dict[str, Any]) -> str | None:
    if "descriptions" not in cve:
        return None
    descriptions = cve["descriptions"]
    _require(isinstance(descriptions, list), "Field 'descriptions' must be a list.")

    english_description: str | None = None
    for item in descriptions:
        _require(isinstance(item, dict), "Each description entry must be an object.")
        lang = item.get("lang")
        value = item.get("value")
        _require(
            isinstance(lang, str) and isinstance(value, str),
            "Description 'lang' and 'value' must be strings.",
        )
        if lang == "en" and value.strip() and english_description is None:
            english_description = value
    return english_description


def _validate_optional_str(container: dict[str, Any], key: str) -> str | None:
    if key not in container:
        return None
    val = container[key]
    if not isinstance(val, str) or not val.strip():
        raise ValueError(f"Field '{key}' must be a non-empty string.")
    return val


def _extract_cvss_v31(cve: dict[str, Any]) -> dict[str, Any] | None:
    if "metrics" not in cve:
        return None
    metrics = cve["metrics"]
    _require(isinstance(metrics, dict), "Field 'metrics' must be an object.")

    if "cvssMetricV31" not in metrics:
        return None
    metric_list = metrics["cvssMetricV31"]
    _require(isinstance(metric_list, list), "Field 'cvssMetricV31' must be a list.")
    if not metric_list:
        return None

    for entry in metric_list:
        _require(
            isinstance(entry, dict), "Each entry in 'cvssMetricV31' must be an object."
        )

    selected = next(
        (entry for entry in metric_list if entry.get("type") == "Primary"),
        metric_list[0],
    )

    cvss_data = selected.get("cvssData")
    _require(isinstance(cvss_data, dict), "Field 'cvssData' must be an object.")

    if "baseScore" not in cvss_data:
        raise ValueError("Field 'baseScore' is required in cvssData.")
    raw_score = cvss_data["baseScore"]
    if (
        isinstance(raw_score, bool)
        or not isinstance(raw_score, (int, float))
        or not math.isfinite(raw_score)
        or not (0.0 <= float(raw_score) <= 10.0)
    ):
        raise ValueError("Field 'baseScore' must be a finite number between 0 and 10.")

    version = _validate_optional_str(cvss_data, "version")
    if version is not None and version != "3.1":
        raise ValueError("CVSS version must be '3.1'.")

    vector = _validate_optional_str(cvss_data, "vectorString")
    source = _validate_optional_str(selected, "source")

    return {
        "cvss_version": version,
        "score": float(raw_score),
        "score_source": source,
        "vector": vector,
        "cvss_data": dict(cvss_data),
    }


def extract_record(payload: Any, cve_id: str) -> dict[str, Any] | None:
    _require(isinstance(payload, dict), "Payload must be a JSON object.")

    vulnerabilities = payload.get("vulnerabilities")
    if not isinstance(vulnerabilities, list) or len(vulnerabilities) > 1:
        raise ValueError("Field 'vulnerabilities' must be a list of 0 or 1 items.")

    if not vulnerabilities:
        return None

    wrapper = vulnerabilities[0]
    _require(
        isinstance(wrapper, dict) and isinstance(wrapper.get("cve"), dict),
        "Vulnerability item must contain a 'cve' object.",
    )

    cve = wrapper["cve"]
    record_id = cve.get("id")
    if not isinstance(record_id, str) or record_id != cve_id:
        raise ValueError("CVE identifier in payload does not match requested ID.")

    vuln_status = _validate_optional_str(cve, "vulnStatus")
    description = _extract_description(cve)

    if vuln_status is None or vuln_status == "Rejected":
        cvss_info = None
    else:
        cvss_info = _extract_cvss_v31(cve)

    return {
        "cve_id": record_id,
        "vuln_status": vuln_status,
        "description": description,
        "cvss": cvss_info,
    }


def build_report(
    record: dict[str, Any] | None,
    cve_id: str,
    variant: int,
) -> dict[str, Any]:
    if (
        isinstance(variant, bool)
        or not isinstance(variant, int)
        or variant not in VARIANT_RULES
    ):
        raise ValueError("Variant must be an integer between 1 and 15.")

    threshold, field, expected = VARIANT_RULES[variant]
    rule = {
        "threshold": threshold,
        "field": field,
        "expected": expected,
    }

    if record is None:
        return {
            "cve_id": cve_id,
            "variant": variant,
            "description": None,
            "vuln_status": None,
            "cvss_version": None,
            "score": None,
            "score_source": None,
            "vector": None,
            "rule": rule,
            "observed": None,
            "decision": "not_found",
        }

    vuln_status = record.get("vuln_status")
    description = record.get("description")
    cvss = record.get("cvss")

    if vuln_status == "Rejected":
        return {
            "cve_id": cve_id,
            "variant": variant,
            "description": description,
            "vuln_status": vuln_status,
            "cvss_version": None,
            "score": None,
            "score_source": None,
            "vector": None,
            "rule": rule,
            "observed": None,
            "decision": "rejected",
        }

    if vuln_status is None or cvss is None:
        return {
            "cve_id": cve_id,
            "variant": variant,
            "description": description,
            "vuln_status": vuln_status,
            "cvss_version": None,
            "score": None,
            "score_source": None,
            "vector": None,
            "rule": rule,
            "observed": None,
            "decision": "insufficient_data",
        }

    cvss_data = cvss["cvss_data"]
    if field not in cvss_data:
        return {
            "cve_id": cve_id,
            "variant": variant,
            "description": description,
            "vuln_status": vuln_status,
            "cvss_version": cvss["cvss_version"],
            "score": cvss["score"],
            "score_source": cvss["score_source"],
            "vector": cvss["vector"],
            "rule": rule,
            "observed": None,
            "decision": "insufficient_data",
        }

    observed = cvss_data[field]
    allowed = ALLOWED_FIELD_VALUES[field]
    if not isinstance(observed, str) or observed not in allowed:
        raise ValueError(f"Invalid value for '{field}': {observed!r}.")

    score: float = cvss["score"]
    decision = "review" if (score >= threshold and observed == expected) else "other"

    return {
        "cve_id": cve_id,
        "variant": variant,
        "description": description,
        "vuln_status": vuln_status,
        "cvss_version": cvss["cvss_version"],
        "score": score,
        "score_source": cvss["score_source"],
        "vector": cvss["vector"],
        "rule": rule,
        "observed": observed,
        "decision": decision,
    }
