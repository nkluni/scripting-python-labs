import json
from pathlib import Path

import pytest

SAMPLE_PATH = Path(__file__).parents[1] / "data" / "nvd_sample.json"


@pytest.fixture(autouse=True)
def isolated_environment(monkeypatch):
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    monkeypatch.delattr("requests.sessions.Session.request")


@pytest.fixture
def payload():
    return json.loads(SAMPLE_PATH.read_text(encoding="utf-8"))


@pytest.fixture
def cve(payload):
    return payload["vulnerabilities"][0]["cve"]


@pytest.fixture
def cvss_data(cve):
    return cve["metrics"]["cvssMetricV31"][0]["cvssData"]
