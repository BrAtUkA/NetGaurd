"""
NetGuard - IPinfo Lite REST API client (on-demand precision lookup).

Used only when the user clicks something on the world map — never in
the inline capture path. Gives city-level precision and lat/lon that
the local IPinfo Lite mmdb doesn't carry.

Quotas:
    IPinfo free plan = 50,000 lookups / month. We won't approach that
    because (a) this only fires on user clicks and (b) we cache every
    response in-process. 5,000-entry LRU cache is sized to cover a
    full demo session without re-hitting the API.

The token is read from the IPINFO_TOKEN env var. If the token is
missing or the request fails, we return None and the frontend just
falls back to the inline GeoLite2 data.

Endpoint: https://ipinfo.io/{ip}?token=...
Sample response:
    {
      "ip": "8.8.8.8",
      "hostname": "dns.google",
      "city": "Mountain View",
      "region": "California",
      "country": "US",
      "loc": "37.4056,-122.0775",
      "org": "AS15169 Google LLC",
      "postal": "94043",
      "timezone": "America/Los_Angeles",
      "anycast": true
    }

NOTE: there is also a `/lite/{ip}` endpoint that returns only the same
fields as the IPinfo Lite mmdb (country + ASN, no city/coords). We
deliberately use the standard endpoint here because the *whole point*
of this API tier is to get city-level precision that the local mmdb
files lack.
"""

from __future__ import annotations

import json
import logging
import os
import urllib.request
import urllib.parse
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from typing import Optional

logger = logging.getLogger(__name__)

_API_BASE = "https://ipinfo.io/"
_TIMEOUT_SEC = 4.0

# Cache freshness window. IPinfo results don't change frequently for a
# given IP; a week is conservative. Stale entries are silently
# re-fetched on next lookup.
_CACHE_TTL = timedelta(days=7)


def _get_token() -> Optional[str]:
    """Read the token from env. Returns None if unset (caller decides
    whether to fail loudly or quietly)."""
    t = os.environ.get("IPINFO_TOKEN")
    return t.strip() if t else None


def _cache_get(ip: str) -> Optional[dict]:
    """Read a single IP from the persistent Mongo cache. Returns None
    if the entry doesn't exist or is older than _CACHE_TTL."""
    try:
        from app.db.connection import get_db
        from app.db.schema import COLL_IPINFO_CACHE
        doc = get_db()[COLL_IPINFO_CACHE].find_one({"ip": ip})
    except Exception:
        return None
    if not doc:
        return None
    cached_at = doc.get("cached_at")
    if not isinstance(cached_at, datetime):
        return None
    if cached_at.tzinfo is None:
        cached_at = cached_at.replace(tzinfo=timezone.utc)
    if datetime.now(timezone.utc) - cached_at > _CACHE_TTL:
        return None
    return doc.get("data") or None


def _cache_put(ip: str, data: dict) -> None:
    """Upsert a fresh IPinfo response into the persistent cache."""
    try:
        from app.db.connection import get_db
        from app.db.schema import COLL_IPINFO_CACHE
        get_db()[COLL_IPINFO_CACHE].update_one(
            {"ip": ip},
            {"$set": {
                "ip": ip,
                "data": data,
                "cached_at": datetime.now(timezone.utc),
            }},
            upsert=True,
        )
    except Exception as e:
        logger.debug("ipinfo cache write failed for %s: %s", ip, e)


@lru_cache(maxsize=5000)
def lookup(ip: str) -> Optional[dict]:
    """
    Hit IPinfo's endpoint for a single IP, with two layers of caching:

      1. In-process LRU (this function's @lru_cache wrapper) — instant
         on repeat lookups in the same backend lifetime.
      2. Persistent MongoDB cache (ipinfo_cache collection) — survives
         restarts so a fresh boot doesn't fan out 100+ API calls.

    Returns the parsed JSON dict (with 'latitude'/'longitude' split
    out of 'loc' and 'asn' / 'as_name' parsed out of 'org') or None
    on any failure.
    """
    cached = _cache_get(ip)
    if cached is not None:
        return cached

    token = _get_token()
    if not token:
        logger.debug("IPinfo API skipped — no IPINFO_TOKEN")
        return None
    try:
        url = f"{_API_BASE}{urllib.parse.quote(ip)}?token={urllib.parse.quote(token)}"
        req = urllib.request.Request(url, headers={"User-Agent": "NetGuard/0.1"})
        with urllib.request.urlopen(req, timeout=_TIMEOUT_SEC) as resp:
            if resp.status != 200:
                logger.warning("IPinfo returned HTTP %s for %s", resp.status, ip)
                return None
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
    except Exception as e:
        logger.info("IPinfo lookup failed for %s: %s", ip, e)
        return None

    # The standard endpoint returns coords as a single "loc" string
    # ("lat,lon"); we split into separate floats. The "org" field
    # contains "ASNUM AS Name" together — also split for the dashboard.
    loc = data.get("loc")
    if isinstance(loc, str) and "," in loc:
        try:
            lat_s, lon_s = loc.split(",", 1)
            data["latitude"] = float(lat_s)
            data["longitude"] = float(lon_s)
        except Exception:
            pass
    org = data.get("org")
    if isinstance(org, str) and org.startswith("AS"):
        parts = org.split(" ", 1)
        if len(parts) == 2:
            data["asn"] = parts[0]
            data["as_name"] = parts[1]
    _cache_put(ip, data)
    return data
