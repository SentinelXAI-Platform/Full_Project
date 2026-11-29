import logging
from typing import Any, Dict, List

import requests

from app.core.config import settings

logger = logging.getLogger("sentinelx.nvd")
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def lookup_cves(service: str, version: str, limit: int = 5) -> List[Dict[str, Any]]:
    query = f"{service} {version}".strip()
    if not query:
        return []
    headers = {}
    if settings.NVD_API_KEY:
        headers["apiKey"] = settings.NVD_API_KEY
    try:
        res = requests.get(
            NVD_URL,
            params={"keywordSearch": query, "resultsPerPage": limit},
            headers=headers,
            timeout=12,
        )
        res.raise_for_status()
        items = res.json().get("vulnerabilities") or []
        parsed = []
        for item in items[:limit]:
            cve = item.get("cve") or {}
            metrics = cve.get("metrics") or {}
            cvss = None
            for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                if metrics.get(key):
                    cvss = metrics[key][0].get("cvssData", {}).get("baseScore")
                    break
            descs = cve.get("descriptions") or []
            en = next((d.get("value") for d in descs if d.get("lang") == "en"), "")
            parsed.append({
                "cve_id": cve.get("id"),
                "cvss": cvss,
                "description": (en or "")[:400],
                "source": "nvd",
                "query": query,
            })
        return parsed
    except Exception as exc:
        logger.warning("NVD lookup failed for %s: %s", query, exc)
        return []
