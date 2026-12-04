"""Threat-intelligence lookups (optional).

All lookups are read-only and are switched off unless you pass --online.
Keys come from environment variables, never from the code:
  VIRUSTOTAL_API_KEY   - file hash and URL reputation (free tier: 4 lookups/min)
Domain age uses RDAP (the modern WHOIS), which needs no key.
"""
from __future__ import annotations

import base64
import json
import os
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Protocol


class Intel(Protocol):
    def domain_age_days(self, domain: str) -> int | None: ...
    def file_reputation(self, sha256: str) -> dict | None: ...
    def url_reputation(self, url: str) -> dict | None: ...


class OfflineIntel:
    """Default: no network calls at all."""
    name = "offline"

    def domain_age_days(self, domain: str) -> int | None:
        return None

    def file_reputation(self, sha256: str) -> dict | None:
        return None

    def url_reputation(self, url: str) -> dict | None:
        return None


class OnlineIntel:
    name = "online"

    def __init__(self, vt_key: str | None = None, timeout: float = 10.0) -> None:
        self.vt_key = vt_key or os.environ.get("VIRUSTOTAL_API_KEY")
        self.timeout = timeout
        self._cache: dict[str, object] = {}

    def _get(self, url: str, headers: dict | None = None) -> dict | None:
        if url in self._cache:
            return self._cache[url]  # type: ignore[return-value]
        req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "phish-analyst/1.0",
                                                   **(headers or {})})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                data = json.loads(r.read().decode("utf-8", "replace"))
        except urllib.error.HTTPError as e:
            data = {"_http_status": e.code}
        except Exception as e:  # network down, DNS, timeout...
            data = {"_error": type(e).__name__}
        self._cache[url] = data
        return data

    def domain_age_days(self, domain: str) -> int | None:
        if not domain:
            return None
        data = self._get(f"https://rdap.org/domain/{domain}")
        for ev in (data or {}).get("events", []) or []:
            if ev.get("eventAction") == "registration" and ev.get("eventDate"):
                try:
                    when = datetime.fromisoformat(ev["eventDate"].replace("Z", "+00:00"))
                    return max(0, (datetime.now(timezone.utc) - when).days)
                except ValueError:
                    return None
        return None

    def _vt(self, path: str) -> dict | None:
        if not self.vt_key:
            return None
        data = self._get(f"https://www.virustotal.com/api/v3/{path}", {"x-apikey": self.vt_key})
        if not data or "data" not in data:
            return {"found": False, **({"status": data.get("_http_status")} if data else {})}
        stats = data["data"].get("attributes", {}).get("last_analysis_stats", {})
        return {"found": True, "malicious": stats.get("malicious", 0), "suspicious": stats.get("suspicious", 0),
                "harmless": stats.get("harmless", 0), "undetected": stats.get("undetected", 0)}

    def file_reputation(self, sha256: str) -> dict | None:
        return self._vt(f"files/{sha256}")

    def url_reputation(self, url: str) -> dict | None:
        uid = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
        res = self._vt(f"urls/{uid}")
        time.sleep(0)  # placeholder for rate limiting if you batch many URLs
        return res
