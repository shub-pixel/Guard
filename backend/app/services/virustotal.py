"""Optional, explicitly opt-in VirusTotal URL reputation lookup."""

from __future__ import annotations

import base64
import json
import os
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from app.services.url_analyzer import validate_url


def lookup_url_virustotal(url: str) -> dict[str, Any]:
    """Submit a URL reputation lookup to VirusTotal v3 only when explicitly requested.

    Uses VIRUSTOTAL_API_KEY from the environment. Returns a clean status object
    even when the key is not configured.
    """
    cleaned = (url or "").strip()
    valid, error = validate_url(cleaned)
    if not valid:
        raise ValueError(error or "Invalid URL.")

    api_key = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
    if not api_key:
        return {
            "configured": False,
            "sent_externally": False,
            "url": cleaned,
            "message": (
                "VirusTotal API key is not configured on this server (set VIRUSTOTAL_API_KEY). "
                "No data was sent externally."
            ),
            "stats": None,
        }

    url_id = base64.urlsafe_b64encode(cleaned.encode("utf-8")).decode("ascii").rstrip("=")
    endpoint = f"https://www.virustotal.com/api/v3/urls/{url_id}"
    req = Request(
        endpoint,
        headers={
            "x-apikey": api_key,
            "Accept": "application/json",
        },
        method="GET",
    )

    try:
        with urlopen(req, timeout=10) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
        attrs = payload.get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats")
        return {
            "configured": True,
            "sent_externally": True,
            "url": cleaned,
            "message": "VirusTotal reputation report retrieved.",
            "stats": stats,
        }
    except HTTPError as exc:
        if exc.code == 404:
            return {
                "configured": True,
                "sent_externally": True,
                "url": cleaned,
                "message": "VirusTotal has no cached report for this URL yet.",
                "stats": None,
            }
        raise ValueError(f"VirusTotal API returned HTTP {exc.code}.") from exc
    except URLError as exc:
        raise ValueError("Unable to reach VirusTotal API from this environment.") from exc
