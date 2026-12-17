import json
from unittest.mock import Mock

import pytest
import requests

from labs.lab04 import main as cli
from labs.lab04.tests.conftest import SAMPLE_PATH

CVE_ID = "CVE-2099-10001"


@pytest.fixture(autouse=True)
def variant_five(monkeypatch):
    monkeypatch.setattr(cli, "VARIANT_NUMBER", 5)


def test_local_file_gives_report_without_network(monkeypatch, capsys):
    fake_get = Mock()
    monkeypatch.setattr(requests, "get", fake_get)
    code = cli.main(["--cve", CVE_ID, "--input", str(SAMPLE_PATH)])
    output = capsys.readouterr()
    report = json.loads(output.out)
    assert code == 0
    assert report["variant"] == 5
    assert report["decision"] == "review"
    assert output.err == ""
    fake_get.assert_not_called()


def test_network_mode_not_found(monkeypatch, capsys):
    fake_fetch = Mock(return_value={"vulnerabilities": []})
    monkeypatch.setattr(cli.api_client, "fetch_response", fake_fetch)
    assert cli.main(["--cve", CVE_ID]) == 0
    assert json.loads(capsys.readouterr().out)["decision"] == "not_found"
    fake_fetch.assert_called_once_with(CVE_ID)


@pytest.mark.parametrize("content", [b"{", b"\xff\xfe", b"[]"])
def test_bad_file_content(tmp_path, capsys, content):
    path = tmp_path / "bad.json"
    path.write_bytes(content)
    assert cli.main(["--cve", CVE_ID, "--input", str(path)]) == 1
    output = capsys.readouterr()
    assert output.out == ""
    assert "Помилка" in output.err


def test_missing_file(tmp_path, capsys):
    path = tmp_path / "missing.json"
    assert cli.main(["--cve", CVE_ID, "--input", str(path)]) == 1
    output = capsys.readouterr()
    assert output.out == ""
    assert "не вдалося прочитати" in output.err


@pytest.mark.parametrize(
    "error, message",
    [
        (requests.Timeout("secret"), "час очікування"),
        (requests.ConnectionError("secret"), "з'єднатися"),
        (requests.exceptions.JSONDecodeError("secret", "{", 1), "JSON"),
        (requests.TooManyRedirects("secret"), "виконати запит"),
        (requests.HTTPError("secret", response=Mock(status_code=404)), "404"),
    ],
)
def test_network_errors(monkeypatch, capsys, error, message):
    monkeypatch.setattr(cli.api_client, "fetch_response", Mock(side_effect=error))
    assert cli.main(["--cve", CVE_ID]) == 1
    output = capsys.readouterr()
    assert output.out == ""
    assert message in output.err
    assert "secret" not in output.err


@pytest.mark.parametrize(
    "argv",
    [
        [],
        ["--cve", "cve-2099-10001"],
        ["--cve", "CVE-2099-123"],
        ["--cve", "CVE-2099-10001\n"],
    ],
)
def test_invalid_arguments(capsys, argv):
    with pytest.raises(SystemExit) as caught:
        cli.main(argv)
    assert caught.value.code == 2
    assert capsys.readouterr().out == ""


@pytest.mark.parametrize("variant", [0, 16, True, "5", None])
def test_invalid_variant(monkeypatch, capsys, variant):
    monkeypatch.setattr(cli, "VARIANT_NUMBER", variant)
    assert cli.main(["--cve", CVE_ID, "--input", str(SAMPLE_PATH)]) == 2
    output = capsys.readouterr()
    assert output.out == ""
    assert "варіанта" in output.err
