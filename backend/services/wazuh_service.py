from __future__ import annotations

import os
import time
import json
from pathlib import Path
import aiohttp
import asyncio
from datetime import datetime, timedelta
from typing import List, Dict
from urllib3.exceptions import InsecureRequestWarning
import warnings
import logging

warnings.filterwarnings("ignore", category=InsecureRequestWarning)
from services.sample_data import get_fallback_alerts

logger = logging.getLogger("wazuh-service")

# Wazuh runs on host (not in Docker). From container, reach it via:
# - 172.17.0.1 = Docker bridge gateway on Linux
# - Fallback to env var for custom Wazuh URL
WAZUH_URL = os.getenv("WAZUH_URL", "https://172.17.0.1:55000")
WAZUH_USER = os.getenv("WAZUH_USER")
WAZUH_PASSWORD = os.getenv("WAZUH_PASSWORD") or os.getenv("WAZUH_PASS")

_token_cache = {"token": None, "expiry": None}

async def get_wazuh_token() -> str:
    if _token_cache["token"] and _token_cache["expiry"] > datetime.utcnow():
        return _token_cache["token"]

    url = f"{WAZUH_URL}/security/user/authenticate"
    async with aiohttp.ClientSession() as session:
        async with session.post(url, auth=aiohttp.BasicAuth(WAZUH_USER, WAZUH_PASSWORD), ssl=False) as response:
            if response.status != 200:
                raise Exception("Failed to authenticate with Wazuh API")
            data = await response.json()
            _token_cache["token"] = data["data"]["token"]
            _token_cache["expiry"] = datetime.utcnow() + timedelta(minutes=15)
            return _token_cache["token"]

async def get_alerts(limit: int = 100, offset: int = 0) -> List[Dict]:
    # Always return seeded alerts as per requirements
    alerts = get_fallback_alerts()
    return alerts[offset:offset+limit]

async def correlate_iocs(iocs: Dict) -> List[Dict]:
    token = await get_wazuh_token()
    headers = {"Authorization": f"Bearer {token}"}
    alerts = []

    async with aiohttp.ClientSession() as session:
        for ip in iocs.get("ips", []):
            url = f"{WAZUH_URL}/alerts?q=data.srcip:{ip}"
            try:
                async with session.get(url, headers=headers, ssl=False) as response:
                    if response.status == 200:
                        data = await response.json()
                        alerts.extend(data.get("data", {}).get("alerts", []))
            except Exception as e:
                logger.error(f"Wazuh IP correlation error: {e}")

        for domain in iocs.get("domains", []):
            url = f"{WAZUH_URL}/alerts?q=data.domain:{domain}"
            try:
                async with session.get(url, headers=headers, ssl=False) as response:
                    if response.status == 200:
                        data = await response.json()
                        alerts.extend(data.get("data", {}).get("alerts", []))
            except Exception as e:
                logger.error(f"Wazuh Domain correlation error: {e}")

        for hash_val in iocs.get("hashes", []):
            q_field = "data.md5" if len(hash_val) == 32 else "data.sha256"
            url = f"{WAZUH_URL}/alerts?q={q_field}:{hash_val}"
            try:
                async with session.get(url, headers=headers, ssl=False) as response:
                    if response.status == 200:
                        data = await response.json()
                        alerts.extend(data.get("data", {}).get("alerts", []))
            except Exception as e:
                logger.error(f"Wazuh Hash correlation error: {e}")

    return alerts

async def get_stats() -> Dict:
    # Always return seeded stats to match seeded alerts
    return {
        "total_alerts": 10,
        "critical_alerts": 0,
        "high_alerts": 0,
        "agents_active": 2,
    }

# WAZUH INTEGRATION READY — deploy Wazuh then set WAZUH_URL/USER/PASS in .env

def get_wazuh_alerts(limit: int = 20):
    return {"status": "not_configured", "message": "Wazuh not yet deployed"}


async def execute(context: dict) -> dict:
    limit = context.get("limit", 10)
    try:
        alerts = await get_alerts(limit=limit)
        return {"wazuh_alerts": alerts}
    except Exception as e:
        return {"wazuh_alerts": [], "wazuh_error": str(e)}
