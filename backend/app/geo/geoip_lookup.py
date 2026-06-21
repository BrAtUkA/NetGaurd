"""
NetGuard - GeoIP lookup over MaxMind GeoLite2-City.

A thin wrapper around the geoip2 reader that:
  - Catches every "no entry" case the library throws (private IPs, anycast,
    invalid input, IPv6 not in the v4 city DB, etc.) and returns None.
  - Caches results in-process (LRU, 5000 entries). Most home traffic
    re-hits the same ~30 CDN IPs so the cache pays off enormously.
  - Maps RFC1918 / loopback / multicast / link-local / CGNAT addresses
    to a sentinel "INTERNAL" record so the caller can decide whether
    to pin them to the operator's home location.

Lookup result shape (dataclass `GeoResult`):
    GeoResult(
        ip="1.2.3.4",
        country_code="US",          # ISO-3166-1 alpha-2, or None
        country_name="United States",
        city=None,                  # often None for backbone IPs
        latitude=37.751,
        longitude=-97.822,
        is_internal=False,          # True for RFC1918 / loopback / etc.
        is_anycast=False,           # True when MaxMind reports no country
    )

If the .mmdb file is missing or unreadable, the lookup gracefully
returns None for every IP — the rest of the pipeline still works,
the map just stays empty.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import threading
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Optional

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Result type
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class GeoResult:
    ip: str
    country_code: Optional[str]
    country_name: Optional[str]
    city: Optional[str]
    latitude: Optional[float]
    longitude: Optional[float]
    is_internal: bool = False
    is_anycast: bool = False
    # ASN / autonomous-system metadata from IPinfo Lite. None when the
    # IPinfo db isn't loaded or doesn't have an entry. These give the
    # dashboard human-readable owner strings ("Google LLC", "Cloudflare,
    # Inc.") in tooltips and forensics views.
    asn: Optional[str] = None           # e.g. "AS15169"
    as_name: Optional[str] = None       # e.g. "Google LLC"
    as_domain: Optional[str] = None     # e.g. "google.com"
    continent_code: Optional[str] = None


# Sentinel for any RFC1918 / loopback / multicast / link-local address.
# The caller decides what to do with it (typically: pin to the operator's
# home location for map display).
_INTERNAL = GeoResult(
    ip="", country_code=None, country_name=None, city=None,
    latitude=None, longitude=None, is_internal=True,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _is_internal_address(addr: ipaddress._BaseAddress) -> bool:
    """RFC1918 / loopback / link-local / multicast / unspecified /
    CGNAT (100.64.0.0/10) — anything without a public-routable mapping."""
    if addr.is_private or addr.is_loopback or addr.is_multicast:
        return True
    if addr.is_link_local or addr.is_unspecified:
        return True
    if isinstance(addr, ipaddress.IPv4Address):
        # CGNAT range — not flagged by .is_private in older stdlibs.
        if int(addr) >= int(ipaddress.IPv4Address("100.64.0.0")) and \
           int(addr) <= int(ipaddress.IPv4Address("100.127.255.255")):
            return True
    return False


def _default_db_path() -> Path:
    """Look for the MaxMind .mmdb file in two places:
       1. NETGUARD_GEOIP_DB env var (absolute path)
       2. backend/data/GeoLite2-City.mmdb (project convention)
    """
    env = os.environ.get("NETGUARD_GEOIP_DB")
    if env:
        return Path(env)
    backend_dir = Path(__file__).resolve().parent.parent.parent  # backend/
    return backend_dir / "data" / "GeoLite2-City.mmdb"


def _default_ipinfo_path() -> Path:
    """Look for IPinfo Lite mmdb. Returns the project-convention path
    even if the file doesn't exist — the loader checks .exists() before
    opening, so missing IPinfo just means no ASN data (not a crash)."""
    env = os.environ.get("NETGUARD_IPINFO_DB")
    if env:
        return Path(env)
    backend_dir = Path(__file__).resolve().parent.parent.parent
    return backend_dir / "data" / "ipinfo_lite.mmdb"


# ---------------------------------------------------------------------------
# Lookup class
# ---------------------------------------------------------------------------

class GeoIPLookup:
    """
    Thread-safe wrapper. The underlying geoip2.database.Reader IS
    thread-safe for reads (it uses memory-mapped IO), so we don't lock
    around the lookup itself — just around lazy initialisation.

    Typical usage:
        gip = GeoIPLookup()                # uses default path
        result = gip.lookup("8.8.8.8")     # GeoResult or None
    """

    def __init__(
        self,
        db_path: Optional[Path] = None,
        ipinfo_path: Optional[Path] = None,
    ):
        self.db_path = Path(db_path) if db_path else _default_db_path()
        self.ipinfo_path = Path(ipinfo_path) if ipinfo_path else _default_ipinfo_path()
        self._reader = None             # MaxMind reader
        self._ipinfo_reader = None      # IPinfo Lite reader
        self._reader_lock = threading.Lock()
        self._init_attempted = False
        self._ipinfo_init_attempted = False

    # ---- lifecycle ----

    def _ensure_reader(self) -> bool:
        """Lazy-open the .mmdb on first lookup. Returns True if usable,
        False if the file is missing or fails to open. Sets _init_attempted
        so we don't retry the import + open on every call."""
        if self._reader is not None:
            return True
        if self._init_attempted:
            return False
        with self._reader_lock:
            if self._reader is not None:
                return True
            self._init_attempted = True
            if not self.db_path.exists():
                logger.warning(
                    "GeoIP DB not found at %s — map will be empty. "
                    "Download GeoLite2-City.mmdb and drop it there.",
                    self.db_path,
                )
                return False
            try:
                import geoip2.database  # local import keeps startup light
                self._reader = geoip2.database.Reader(str(self.db_path))
                logger.info("GeoIP loaded: %s", self.db_path)
                return True
            except Exception as e:
                logger.warning("GeoIP load failed (%s): %s", self.db_path, e)
                return False

    def _ensure_ipinfo_reader(self) -> bool:
        """Lazy-open the IPinfo Lite .mmdb. IPinfo's mmdb uses the same
        format as MaxMind's, so the `maxminddb` library reads it
        directly (no IPinfo-specific dependency needed)."""
        if self._ipinfo_reader is not None:
            return True
        if self._ipinfo_init_attempted:
            return False
        with self._reader_lock:
            if self._ipinfo_reader is not None:
                return True
            self._ipinfo_init_attempted = True
            if not self.ipinfo_path.exists():
                logger.info(
                    "IPinfo Lite DB not at %s — ASN data won't be available",
                    self.ipinfo_path,
                )
                return False
            try:
                import maxminddb
                self._ipinfo_reader = maxminddb.open_database(str(self.ipinfo_path))
                logger.info("IPinfo Lite loaded: %s", self.ipinfo_path)
                return True
            except Exception as e:
                logger.warning("IPinfo Lite load failed (%s): %s", self.ipinfo_path, e)
                return False

    def close(self) -> None:
        if self._reader is not None:
            try:
                self._reader.close()
            except Exception:
                pass
            self._reader = None
        if self._ipinfo_reader is not None:
            try:
                self._ipinfo_reader.close()
            except Exception:
                pass
            self._ipinfo_reader = None

    # ---- main entry point ----

    def lookup(self, ip: str) -> Optional[GeoResult]:
        """Return a GeoResult for the given IP, or None if we can't
        determine anything useful. Internal addresses come back with
        is_internal=True so the caller can pin them to home."""
        if not ip:
            return None
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        if _is_internal_address(addr):
            return GeoResult(
                ip=ip, country_code=None, country_name=None, city=None,
                latitude=None, longitude=None, is_internal=True,
            )
        # Cache only public IPs — small set in practice.
        return self._lookup_public_cached(ip)

    # ---- cached path ----

    @lru_cache(maxsize=5000)
    def _lookup_public_cached(self, ip: str) -> Optional[GeoResult]:
        """Layered lookup:
            1. MaxMind GeoLite2-City  → country, city, lat/lon
            2. IPinfo Lite mmdb       → ASN, AS name, country fallback

        We trust MaxMind's coords (the only source we have for them
        locally) but allow IPinfo's country to fill in when MaxMind
        returned nothing (anycast IPs etc).
        """
        # 1. MaxMind primary lookup. Falls through to IPinfo if MaxMind
        # has no record at all — we'd still rather have country+ASN
        # than nothing.
        country_code = country_name = city_name = None
        lat = lon = None
        mm_ok = False
        if self._ensure_reader():
            try:
                r = self._reader.city(ip)
                country_code = r.country.iso_code
                country_name = r.country.name
                city_name = r.city.name
                lat = r.location.latitude
                lon = r.location.longitude
                mm_ok = True
            except Exception:
                pass

        # 2. IPinfo Lite — ASN/AS-name + country fallback.
        asn = as_name = as_domain = continent_code = None
        if self._ensure_ipinfo_reader():
            try:
                rec = self._ipinfo_reader.get(ip)
            except Exception:
                rec = None
            if rec:
                asn = rec.get("asn")
                as_name = rec.get("as_name")
                as_domain = rec.get("as_domain")
                continent_code = rec.get("continent_code")
                # Fill country only when MaxMind couldn't (e.g. anycast).
                if country_code is None:
                    country_code = rec.get("country_code")
                    country_name = rec.get("country")

        # If neither source returned anything useful, give up.
        if not mm_ok and asn is None and country_code is None:
            return None

        # MaxMind redacts country for some anycast entries (Cloudflare,
        # parts of Google edge). Mark those so the dashboard can label
        # them clearly in the tooltip.
        is_anycast = country_code is None and lat is not None
        return GeoResult(
            ip=ip,
            country_code=country_code,
            country_name=country_name,
            city=city_name,
            latitude=float(lat) if lat is not None else None,
            longitude=float(lon) if lon is not None else None,
            is_internal=False,
            is_anycast=is_anycast,
            asn=asn,
            as_name=as_name,
            as_domain=as_domain,
            continent_code=continent_code,
        )


# ---------------------------------------------------------------------------
# Module-level singleton
# ---------------------------------------------------------------------------

_singleton: Optional[GeoIPLookup] = None
_singleton_lock = threading.Lock()


def get_geoip() -> GeoIPLookup:
    """Process-wide singleton — share the .mmdb file handle and the cache."""
    global _singleton
    if _singleton is not None:
        return _singleton
    with _singleton_lock:
        if _singleton is None:
            _singleton = GeoIPLookup()
        return _singleton
