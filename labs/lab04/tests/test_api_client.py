from unittest.mock import Mock

import pytest
import requests

from labs.lab04 import api_client

CVE_ID = "CVE-2099-10001"


def make_response(status=200, payload=None):
    """Створити двійник відповіді Requests."""
    response = Mock(spec=requests.Response)
    response.status_code = status
    response.json.return_value = payload
    return response


def test_fetch_uses_expected_request(monkeypatch):
    payload = {"startIndex": 0, "totalResults": 0, "vulnerabilities": []}
    response = make_response(payload=payload)
    fake_get = Mock(return_value=response)
    monkeypatch.setattr(api_client.requests, "get", fake_get)

    assert api_client.fetch_response(CVE_ID) == payload
    fake_get.assert_called_once_with(
        "https://services.nvd.nist.gov/rest/json/cves/2.0",
        params={"cveId": CVE_ID},
        headers={"Accept": "application/json"},
        timeout=(3.05, 10),
        allow_redirects=False,
    )
    response.raise_for_status.assert_called_once_with()


def test_fetch_sends_key_in_header_only(monkeypatch):
    monkeypatch.setenv("NVD_API_KEY", "fake-key")
    fake_get = Mock(return_value=make_response(payload={}))
    monkeypatch.setattr(api_client.requests, "get", fake_get)
    api_client.fetch_response(CVE_ID)
    assert fake_get.call_args.kwargs["headers"]["apiKey"] == "fake-key"
    assert fake_get.call_args.kwargs["params"] == {"cveId": CVE_ID}


def test_headers_without_key():
    assert api_client.build_headers() == {"Accept": "application/json"}


@pytest.mark.parametrize("value", ["", "   "])
def test_headers_with_blank_key(monkeypatch, value):
    monkeypatch.setenv("NVD_API_KEY", value)
    assert api_client.build_headers() == {"Accept": "application/json"}


def test_headers_with_key_are_stripped(monkeypatch):
    monkeypatch.setenv("NVD_API_KEY", "  fake-key  ")
    assert api_client.build_headers() == {
        "Accept": "application/json",
        "apiKey": "fake-key",
    }


@pytest.mark.parametrize("error", [requests.Timeout, requests.ConnectionError])
def test_network_error(monkeypatch, error):
    monkeypatch.setattr(api_client.requests, "get", Mock(side_effect=error()))
    with pytest.raises(error):
        api_client.fetch_response(CVE_ID)


def test_http_error(monkeypatch):
    response = make_response(status=404)
    response.raise_for_status.side_effect = requests.HTTPError(response=response)
    monkeypatch.setattr(api_client.requests, "get", Mock(return_value=response))
    with pytest.raises(requests.HTTPError):
        api_client.fetch_response(CVE_ID)
    response.json.assert_not_called()


@pytest.mark.parametrize("status", [204, 302])
def test_unexpected_status(monkeypatch, status):
    response = make_response(status=status)
    monkeypatch.setattr(api_client.requests, "get", Mock(return_value=response))
    with pytest.raises(requests.HTTPError) as caught:
        api_client.fetch_response(CVE_ID)
    assert caught.value.response.status_code == status


def test_invalid_json(monkeypatch):
    response = make_response()
    response.json.side_effect = requests.exceptions.JSONDecodeError(
        "Invalid JSON", "{", 1
    )
    monkeypatch.setattr(api_client.requests, "get", Mock(return_value=response))
    with pytest.raises(requests.exceptions.JSONDecodeError):
        api_client.fetch_response(CVE_ID)
