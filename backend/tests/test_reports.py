import asyncio
import json

import pytest

from routers import reports
from services import report_service
from services.sample_data import SEEDED_SHA256S


@pytest.fixture(autouse=True)
def report_folder(tmp_path, monkeypatch):
    monkeypatch.setattr(reports, "REPORTS_OUTPUT_PATH", tmp_path)
    monkeypatch.setattr(report_service, "REPORTS_OUTPUT_PATH", tmp_path)
    return tmp_path


def test_a_report_can_be_told_apart_in_the_list():
    analysis_id = sorted(SEEDED_SHA256S)[0]
    made = asyncio.run(report_service.generate_report(analysis_id, "Sana"))
    [listed] = asyncio.run(reports.list_reports())
    assert listed["report_id"] == made["report_id"]
    assert listed["analysis_id"] == analysis_id
    assert listed["file_name"] == "mirai_sample.elf"
    assert listed["risk_level"] == "HIGH"


def test_an_unknown_analysis_gets_no_report(report_folder):
    with pytest.raises(ValueError):
        asyncio.run(report_service.generate_report("0" * 64, "Sana"))
    assert not list(report_folder.iterdir())


def test_a_damaged_report_does_not_hide_the_others(report_folder):
    (report_folder / "a.json").write_text("{")
    (report_folder / "b.json").write_text(json.dumps({"file_name": "b.exe"}))
    assert {report["file_name"] for report in asyncio.run(reports.list_reports())} == {None, "b.exe"}


def test_file_names_are_escaped_in_the_report():
    page = report_service.REPORT_TEMPLATE.render(
        file_name="<img src=x>", sha256="", generated_at="", risk_level="HIGH", analyst="",
        analysis={}, indicators=[], virustotal={},
    )
    assert "<img" not in page
