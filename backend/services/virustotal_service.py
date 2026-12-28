from __future__ import annotations

import asyncio
import os
import re
import aiohttp
import json
from pathlib import Path
from fastapi import HTTPException

VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY")
VT_BASE_URL = "https://www.virustotal.com/api/v3"
TMP_PATH = Path("/tmp/samples")

async def lookup_hash(sha256: str) -> dict:
    """Lookup a file hash in VirusTotal and return the result."""
    if not re.fullmatch(r"[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}", sha256):
        return {"error": "Not an MD5, SHA-1 or SHA-256 hash", "sha256": sha256}
    if not VIRUSTOTAL_API_KEY:
        return {"error": "VIRUSTOTAL_API_KEY is not configured", "sha256": sha256}
    url = f"{VT_BASE_URL}/files/{sha256}"
    headers = {"x-apikey": VIRUSTOTAL_API_KEY}

    async with aiohttp.ClientSession() as session:
        try:
            async with session.get(url, headers=headers) as response:
                if response.status == 404:
                    return {"not_found": True, "sha256": sha256}
                elif response.status == 429:
                    await asyncio.sleep(60)
                    async with session.get(url, headers=headers) as retry_response:
                        if retry_response.status != 200:
                            raise HTTPException(status_code=retry_response.status, detail="Rate limit exceeded")
                        data = await retry_response.json()
                elif response.status != 200:
                    raise HTTPException(status_code=response.status, detail="Error fetching data from VirusTotal")
                else:
                    data = await response.json()

            attributes = data.get("data", {}).get("attributes", {})
            result = {
                "last_analysis_stats": attributes.get("last_analysis_stats"),
                "detection_ratio": f"{attributes.get('last_analysis_stats', {}).get('malicious', 0)}/"
                                   f"{sum(attributes.get('last_analysis_stats', {}).values())}",
                "last_analysis_results": [
                    {"engine_name": engine, "result": details.get("category")}
                    for engine, details in attributes.get("last_analysis_results", {}).items()
                    if details.get("category") in ["malicious", "suspicious"]
                ][:15],
                "first_submission_date": attributes.get("first_submission_date"),
                "last_analysis_date": attributes.get("last_analysis_date"),
                "popular_threat_classification": attributes.get("popular_threat_classification", {}).get("suggested_threat_label"),
                "names": attributes.get("names"),
                "community_score": attributes.get("reputation"),
                "vt_link": f"https://www.virustotal.com/gui/file/{sha256}"
            }

            result_path = TMP_PATH / sha256 / "virustotal.json"
            result_path.parent.mkdir(parents=True, exist_ok=True)
            with result_path.open("w") as f:
                json.dump(result, f, indent=4)

            return result

        except Exception as e:
            return {"error": str(e), "sha256": sha256}


async def execute(context: dict) -> dict:
    sha256 = context.get("sha256")
    if not sha256:
        static_analysis = context.get("static_analysis", {})
        sha256 = static_analysis.get("sha256")
    if not sha256:
        return {"error": "Missing sha256 in context for VirusTotal lookup"}
    result = await lookup_hash(sha256)
    return {"virustotal": result}
