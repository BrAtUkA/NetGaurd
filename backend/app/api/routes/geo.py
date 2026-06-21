"""
NetGuard - geo lookup endpoint.

Called from the dashboard when the user clicks an arc or a country
on the world map. Returns a single IP's high-precision geo data via
the IPinfo API (token from IPINFO_TOKEN env var, server-side only).

Why this is server-side and not browser-side:
  - The IPinfo token shouldn't be exposed in client JS.
  - The lru_cache on the IPinfo client persists across calls during
    the backend's lifetime — a click on the same IP twice in a session
    costs one network round-trip.
  - The dashboard can still degrade gracefully: if the endpoint
    returns 502 (no token / API failure), the frontend keeps using
    the inline GeoLite2 data it already has.
"""

from __future__ import annotations

import ipaddress
import logging
from concurrent.futures import ThreadPoolExecutor

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from app.api.deps import get_aggregations
from app.db.aggregations import DashboardAggregations
from app.geo import ipinfo_api, rdap, reverse_dns
from app.geo.geoip_lookup import get_geoip

logger = logging.getLogger(__name__)

router = APIRouter()


@router.get("/lookup/{ip}")
def geo_lookup(ip: str):
    """
    Return the merged geo record for a single IP.

    Priority:
      1. Local geo (MaxMind + IPinfo Lite mmdb) — always returned for
         consistency with the inline flow-doc data.
      2. IPinfo standard API — if available, overlays high-precision
         city + coords. Marked with `source: "ipinfo_api"` so the
         dashboard can show a 'precise' badge.

    Internal addresses come back with `is_internal: true` and no coords.
    """
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        raise HTTPException(400, f"invalid ip: {ip!r}")

    g = get_geoip()
    local = g.lookup(ip)
    # local is None only for invalid IPs (handled above) — but be safe.
    if local is None:
        local_payload: dict = {"ip": ip}
    else:
        local_payload = {
            "ip": ip,
            "country_code": local.country_code,
            "country_name": local.country_name,
            "city":         local.city,
            "latitude":     local.latitude,
            "longitude":    local.longitude,
            "is_internal":  local.is_internal,
            "is_anycast":   local.is_anycast,
            "asn":          local.asn,
            "as_name":      local.as_name,
            "as_domain":    local.as_domain,
            "continent_code": local.continent_code,
        }

    # Skip the API call for internal addresses — IPinfo would just
    # return an error.
    if local and local.is_internal:
        local_payload["source"] = "local"
        return local_payload

    api = ipinfo_api.lookup(ip)
    if api is None:
        # No token configured, network failure, or rate-limit. Return
        # what we have locally + a flag the dashboard can read.
        local_payload["source"] = "local"
        local_payload["api_available"] = False
        return local_payload

    # Overlay IPinfo's higher-precision fields. Local values are
    # preserved when IPinfo has nothing.
    merged = dict(local_payload)
    merged.update({
        "city":         api.get("city") or merged.get("city"),
        "region":       api.get("region"),
        "country_code": api.get("country") or merged.get("country_code"),
        "country_name": api.get("country") or merged.get("country_name"),
        "hostname":     api.get("hostname"),
        "postal":       api.get("postal"),
        "timezone":     api.get("timezone"),
        "anycast":      api.get("anycast", merged.get("is_anycast", False)),
        "asn":          api.get("asn") or merged.get("asn"),
        "as_name":      api.get("as_name") or merged.get("as_name"),
        # IPinfo's lat/lon trumps MaxMind when both exist — IPinfo's
        # precision is what we paid the API call for.
        "latitude":     api.get("latitude") if api.get("latitude") is not None else merged.get("latitude"),
        "longitude":    api.get("longitude") if api.get("longitude") is not None else merged.get("longitude"),
        "source":       "ipinfo_api",
    })
    return merged


@router.get("/details/{ip}")
def geo_details(
    ip: str,
    agg: DashboardAggregations = Depends(get_aggregations),
):
    """
    Comprehensive IP detail bundle — powers the IP-info modal in the
    forensics + map views. Aggregates four free, legitimate sources:

      1. Local geo (MaxMind + IPinfo Lite mmdb)
      2. IPinfo standard API (city, region, hostname, coords)
      3. RDAP (registry data: org, abuse contact, CIDR, registry)
      4. Reverse DNS PTR record
      5. NetGuard's own MongoDB — flow history, alert count, top
         ports, first/last seen for this IP

    Each section returns even if some sources fail; the frontend
    decides what to render based on which fields are populated.
    """
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        raise HTTPException(400, f"invalid ip: {ip!r}")

    # 1 & 2 — reuse the merged geo_lookup logic
    geo = geo_lookup(ip)
    # If geo_lookup is internal, no point calling external services.
    is_internal = geo.get("is_internal", False)

    rdap_data = None
    ptr = None
    if not is_internal:
        try:
            rdap_data = rdap.lookup(ip)
        except Exception as e:
            logger.warning("RDAP lookup failed for %s: %s", ip, e)
        try:
            ptr = reverse_dns.lookup(ip)
        except Exception as e:
            logger.warning("PTR lookup failed for %s: %s", ip, e)

    # 5 — your-traffic summary, always run (works on internal IPs too).
    try:
        traffic = agg.ip_traffic_summary(ip, n_seconds=86400)
    except Exception as e:
        logger.warning("traffic summary failed for %s: %s", ip, e)
        traffic = None

    return {
        "ip":      ip,
        "geo":     geo,
        "rdap":    rdap_data,
        "ptr":     ptr,
        "traffic": traffic,
    }


class PrecisionBatchRequest(BaseModel):
    ips: list[str] = Field(..., description="IPs to enrich with IPinfo precision data")


@router.post("/precision-batch")
def precision_batch(payload: PrecisionBatchRequest):
    """
    Batch IPinfo lookup for the world-map's progressive-enrichment
    pass. The /agg/geo-arcs response carries MaxMind-only coords for
    speed; the dashboard then POSTs the IP list here and overlays the
    precise coords as soon as they resolve.

    Implementation:
      - Deduplicate the incoming list.
      - Spread the lookups across a ThreadPoolExecutor so the wall
        time matches the slowest single call, not the sum. The
        ipinfo_api.lookup function consults the Mongo cache + LRU
        first, so most calls return instantly.
      - Skip invalid / private / loopback / multicast IPs — they
        have no public geo.

    Returns: { ip: { latitude, longitude, country, city, asn, as_name }, ... }
    Only IPs with usable geo data are included.
    """
    ips: list[str] = []
    seen: set[str] = set()
    for raw in payload.ips:
        if not raw or raw in seen:
            continue
        try:
            addr = ipaddress.ip_address(raw)
        except ValueError:
            continue
        # Skip address types IPinfo can't usefully geolocate.
        if (addr.is_private or addr.is_loopback or addr.is_multicast
                or addr.is_link_local or addr.is_unspecified):
            continue
        ips.append(raw)
        seen.add(raw)

    if not ips:
        return {"count": 0, "results": {}}

    # Modest worker pool — IPinfo doesn't love hundreds of concurrent
    # connections from one client. 8 is a comfortable balance: large
    # enough to overlap latency, small enough to be polite.
    results: dict[str, dict] = {}
    with ThreadPoolExecutor(max_workers=8) as ex:
        for ip, info in zip(ips, ex.map(ipinfo_api.lookup, ips)):
            if not info:
                continue
            row = {
                "latitude":  info.get("latitude"),
                "longitude": info.get("longitude"),
                "country":   info.get("country"),
                "city":      info.get("city"),
                "region":    info.get("region"),
                "asn":       info.get("asn"),
                "as_name":   info.get("as_name"),
            }
            # Keep only rows that actually carry usable precision.
            if row["latitude"] is None or row["longitude"] is None:
                continue
            results[ip] = row
    return {"count": len(results), "results": results}
