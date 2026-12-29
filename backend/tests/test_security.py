import asyncio
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from fastapi.testclient import TestClient  # noqa: E402

import main  # noqa: E402
from services.sample_data import SEEDED_SHA256S
from services import pfsense_service, report_service  # noqa: E402

client = TestClient(main.app)

INJECTIONS = ["1.2.3.4; reboot", "$(id)", "1.2.3.4 && id", "1.2.3.4\nid", "example.com", "", "fe80::1%;id", "127.0.0.1"]


@pytest.fixture
def ssh(monkeypatch, tmp_path):
    """Firewall settings plus a fake SSH connection that records its commands."""
    commands, options = [], []

    class Result:
        exit_status, stdout, stderr = 0, "", ""

    class Connection:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *_):
            return None

        async def run(self, command):
            commands.append(command)
            return Result()

    def connect(host, **kwargs):
        options.append(kwargs)
        return Connection()

    known_hosts = tmp_path / "known_hosts"
    known_hosts.write_text("")
    for name, value in {"HOST": "fw", "USER": "u", "PASS": "p", "KNOWN_HOSTS": str(known_hosts)}.items():
        monkeypatch.setenv(f"PFSENSE_{name}", value)
    monkeypatch.setattr(pfsense_service.asyncssh, "connect", connect)
    return commands, options


@pytest.mark.parametrize("value", INJECTIONS)
def test_api_refuses_anything_but_an_ip(ssh, value):
    response = client.post("/api/pfsense/block", json={"ip": value, "reason": "test"})
    assert response.status_code == 422
    assert ssh[0] == []


@pytest.mark.parametrize("value", INJECTIONS)
def test_automatic_block_refuses_anything_but_an_ip(ssh, value):
    result = asyncio.run(pfsense_service.block_ip_on_firewall(value))
    assert result["status"] == "error"
    assert ssh[0] == []


def test_valid_ip_is_blocked_over_a_verified_connection(ssh):
    response = client.post("/api/pfsense/block", json={"ip": "203.0.113.7", "reason": "test"})
    assert response.status_code == 200
    assert ssh[0] == ["easyrule block wan 203.0.113.7"]
    assert ssh[1][0]["known_hosts"] == os.environ["PFSENSE_KNOWN_HOSTS"]


def test_no_connection_without_a_host_key(ssh, monkeypatch):
    monkeypatch.delenv("PFSENSE_KNOWN_HOSTS")
    result = asyncio.run(pfsense_service.block_ip_on_firewall("203.0.113.7"))
    assert result["status"] == "error"
    assert ssh[1] == []


@pytest.mark.parametrize("field", ["file_path", "cowrie_sample"])
@pytest.mark.parametrize("path", ["/etc/passwd", "/tmp/samples/../../etc/passwd"])
def test_analyze_refuses_files_outside_the_sample_folders(field, path):
    assert client.post("/api/analyze", params={field: path}).status_code == 400


def test_analyze_without_input_is_a_client_error():
    assert client.post("/api/analyze").status_code == 400


def test_report_id_must_be_a_uuid():
    assert client.get("/api/report/not-a-report/json").status_code == 422


def test_report_for_a_path_is_refused():
    response = client.post("/api/report/generate", json={"analysis_id": "../../etc", "analyst": "a", "formats": []})
    assert response.status_code == 400


def test_report_escapes_html(monkeypatch, tmp_path):
    rendered = []

    class FakeHTML:
        def __init__(self, string):
            rendered.append(string)

        def write_pdf(self, path):
            Path(path).write_bytes(b"")

    monkeypatch.setattr(report_service, "WEASYPRINT_AVAILABLE", True)
    monkeypatch.setattr(report_service, "HTML", FakeHTML)
    monkeypatch.setattr(report_service, "REPORTS_OUTPUT_PATH", tmp_path)
    asyncio.run(report_service.generate_report(sorted(SEEDED_SHA256S)[0], "<script>x</script>"))
    assert "<script>" not in rendered[0]
