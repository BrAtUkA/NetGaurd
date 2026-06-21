"""
NetGuard - RDAP (Registration Data Access Protocol) client.

RDAP is the modern replacement for WHOIS, served by every RIR
(ARIN, RIPE, APNIC, LACNIC, AfriNIC) as a free public JSON API.
No account, no token, no rate limit you'd hit at our scale.

Returns the structured data that ipinfo.io's `/abuse` paid endpoint
exposes — organisation name, abuse email/phone, technical contacts,
allocation country, CIDR range, registration handle — without the
paywall.

We use rdap.org as a bootstrap front-end. It redirects to the
appropriate RIR based on the IP, so we don't have to maintain
our own routing logic.

Parsed shape (all fields optional, depending on what the RIR returned):
    {
        "handle":            "NET-8-8-8-0-2",
        "name":              "GOGL",
        "org_name":          "Google LLC",
        "cidr":              "8.8.8.0/24",
        "start_address":     "8.8.8.0",
        "end_address":       "8.8.8.255",
        "country":           "US",        # ISO-3166-1 alpha-2
        "registry":          "ARIN",
        "registered":        "2024-...",  # ISO timestamp
        "last_changed":      "2024-...",
        "abuse_email":       "network-abuse@google.com",
        "abuse_phone":       "+1-650-253-0000",
        "technical_email":   "arin-contact@google.com",
        "raw_link":          "https://rdap.arin.net/registry/ip/8.8.8.8",
    }
"""

from __future__ import annotations

import json
import logging
import urllib.request
from functools import lru_cache
from typing import Optional

logger = logging.getLogger(__name__)

_BASE = "https://rdap.org/ip/"
_TIMEOUT_SEC = 5.0


def _vcard_value(vcard: list, key: str) -> Optional[str]:
    """Pull a single value out of a vCard array (RDAP entity contact
    info). vCard is an awkwardly-typed JSON array — each entry is
    [name, params, type, value-or-list]."""
    if not isinstance(vcard, list) or len(vcard) < 2:
        return None
    for entry in vcard[1]:
        if not isinstance(entry, list) or not entry:
            continue
        if entry[0] == key:
            # value is at index 3 in v4 vCard; fall back to index 2.
            v = entry[3] if len(entry) > 3 else (entry[2] if len(entry) > 2 else None)
            if isinstance(v, list):
                return " ".join(str(x) for x in v if x)
            return str(v) if v is not None else None
    return None


def _walk_entities(entities: list) -> dict:
    """Walk every entity (recursively — abuse contacts are usually nested
    inside the registrant entity) and collect contacts by role."""
    out: dict = {}
    if not isinstance(entities, list):
        return out
    stack = list(entities)
    while stack:
        e = stack.pop(0)
        if not isinstance(e, dict):
            continue
        roles = [r.lower() for r in (e.get("roles") or []) if isinstance(r, str)]
        vcard = e.get("vcardArray")
        fn    = _vcard_value(vcard, "fn") if vcard else None
        email = _vcard_value(vcard, "email") if vcard else None
        tel   = _vcard_value(vcard, "tel") if vcard else None
        adr   = _vcard_value(vcard, "adr") if vcard else None
        for r in roles:
            slot = out.setdefault(r, {})
            slot.setdefault("name", fn)
            slot.setdefault("email", email)
            slot.setdefault("phone", tel)
            slot.setdefault("address", adr)
        # First registrant we find is also the "org" for top-level display.
        if "registrant" in roles and fn and "org_name" not in out:
            out["org_name"] = fn
        # Recurse into nested entities (abuse contacts live in there).
        sub = e.get("entities")
        if isinstance(sub, list):
            stack.extend(sub)
    return out


@lru_cache(maxsize=2000)
def lookup(ip: str) -> Optional[dict]:
    """Fetch + parse an RDAP record for the given IP. Returns None on
    any failure (network, non-200, parse error). Cached in-process."""
    try:
        url = f"{_BASE}{ip}"
        req = urllib.request.Request(url, headers={
            "Accept": "application/rdap+json",
            "User-Agent": "NetGuard/0.1 (network-ids; +https://github.com)",
        })
        with urllib.request.urlopen(req, timeout=_TIMEOUT_SEC) as resp:
            if resp.status != 200:
                logger.info("RDAP returned HTTP %s for %s", resp.status, ip)
                return None
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
    except Exception as e:
        logger.info("RDAP lookup failed for %s: %s", ip, e)
        return None

    out: dict = {
        "handle":        data.get("handle"),
        "name":          data.get("name"),
        "start_address": data.get("startAddress"),
        "end_address":   data.get("endAddress"),
        "country":       data.get("country"),
    }

    # CIDR string: prefer cidr0_cidrs (modern), fall back to constructing
    # from start/end if absent.
    cidrs = data.get("cidr0_cidrs")
    if isinstance(cidrs, list) and cidrs:
        c = cidrs[0]
        if isinstance(c, dict):
            prefix = c.get("v4prefix") or c.get("v6prefix")
            length = c.get("length")
            if prefix and length is not None:
                out["cidr"] = f"{prefix}/{length}"

    # Allocation events — registration/last-changed timestamps.
    for ev in data.get("events") or []:
        if not isinstance(ev, dict):
            continue
        kind = (ev.get("eventAction") or "").lower()
        when = ev.get("eventDate")
        if kind == "registration":
            out["registered"] = when
        elif kind == "last changed":
            out["last_changed"] = when

    # Walk entities for org + abuse + technical contacts.
    contacts = _walk_entities(data.get("entities") or [])
    out["org_name"] = contacts.get("org_name") or out.get("name")
    if "abuse" in contacts:
        out["abuse_email"] = contacts["abuse"].get("email")
        out["abuse_phone"] = contacts["abuse"].get("phone")
        out["abuse_name"]  = contacts["abuse"].get("name")
    if "technical" in contacts:
        out["technical_email"] = contacts["technical"].get("email")
        out["technical_phone"] = contacts["technical"].get("phone")

    # Heuristic: derive the RIR from the rdap.org-resolved server URL.
    # The links array carries `self`, `up`, etc — `self` points at the
    # final registry. We pick the host's first component.
    for link in data.get("links") or []:
        if not isinstance(link, dict):
            continue
        if link.get("rel") == "self":
            href = link.get("href", "")
            out["raw_link"] = href
            # https://rdap.arin.net/... -> ARIN ; rdap.db.ripe.net -> RIPE
            if "arin" in href.lower():
                out["registry"] = "ARIN"
            elif "ripe" in href.lower():
                out["registry"] = "RIPE"
            elif "apnic" in href.lower():
                out["registry"] = "APNIC"
            elif "lacnic" in href.lower():
                out["registry"] = "LACNIC"
            elif "afrinic" in href.lower():
                out["registry"] = "AFRINIC"
            break
    return out
