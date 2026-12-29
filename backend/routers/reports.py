from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID
from fastapi import APIRouter, HTTPException
from fastapi.responses import JSONResponse, FileResponse

from models.report import ReportGenerateRequest
from services.report_service import generate_report

router = APIRouter(tags=['reports'])

REPORTS_OUTPUT_PATH = Path("/tmp/reports")


@router.post('/report/generate')
async def generate_report_endpoint(request: ReportGenerateRequest):
    try:
        result = await generate_report(request.analysis_id, request.analyst)
        return {
            "report_id": result["report_id"],
            "pdf_url": f"/api/report/{result['report_id']}/pdf" if result["pdf_path"] else None,
            "json_url": f"/api/report/{result['report_id']}/json",
            "ioc_url": f"/api/report/{result['report_id']}/iocs",
        }
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Failed to generate report: {str(exc)}")


@router.get('/report/{report_id}/pdf')
async def get_report_pdf(report_id: UUID):
    pdf_path = REPORTS_OUTPUT_PATH / f"{report_id}.pdf"
    if not pdf_path.exists():
        return JSONResponse(status_code=404, content={"error": "PDF not found"})
    return FileResponse(pdf_path, media_type="application/pdf", filename=f"{report_id}.pdf")


@router.get('/report/{report_id}/json')
async def get_report_json(report_id: UUID):
    json_path = REPORTS_OUTPUT_PATH / f"{report_id}.json"
    if not json_path.exists():
        return JSONResponse(status_code=404, content={"error": "JSON not found"})
    return FileResponse(json_path, media_type="application/json", filename=f"{report_id}.json")


@router.get('/report/{report_id}/iocs')
async def get_report_iocs(report_id: UUID):
    ioc_path = REPORTS_OUTPUT_PATH / f"{report_id}_iocs.txt"
    if not ioc_path.exists():
        return JSONResponse(status_code=404, content={"error": "IOC file not found"})
    return FileResponse(ioc_path, media_type="text/plain", filename=f"{report_id}_iocs.txt")


def _describe(json_file: Path) -> dict:
    report_id = json_file.stem
    try:
        analysis = json.loads(json_file.read_text())
    except ValueError:
        analysis = {}
    return {
        "report_id": report_id,
        "analysis_id": analysis.get("analysis_id"),
        "file_name": analysis.get("file_name"),
        "risk_level": (analysis.get("groq_analysis") or {}).get("risk_level"),
        "generated_at": datetime.fromtimestamp(json_file.stat().st_mtime, tz=timezone.utc).isoformat(),
        # PDFs need WeasyPrint, which may not be installed
        "pdf_url": f"/api/report/{report_id}/pdf" if json_file.with_suffix(".pdf").exists() else None,
        "json_url": f"/api/report/{report_id}/json",
        "ioc_url": f"/api/report/{report_id}/iocs",
    }


@router.get('/report/list')
async def list_reports():
    if not REPORTS_OUTPUT_PATH.exists():
        return []
    reports = [_describe(json_file) for json_file in REPORTS_OUTPUT_PATH.glob("*.json")]
    return sorted(reports, key=lambda report: report["generated_at"], reverse=True)


@router.delete('/report/{report_id}')
async def delete_report(report_id: UUID):
    try:
        for ext in [".pdf", ".json", "_iocs.txt"]:
            file_path = REPORTS_OUTPUT_PATH / f"{report_id}{ext}"
            if file_path.exists():
                os.remove(file_path)
        return {"status": "deleted", "report_id": report_id}
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Failed to delete report: {str(exc)}")
