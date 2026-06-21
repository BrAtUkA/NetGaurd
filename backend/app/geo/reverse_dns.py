"""
NetGuard - reverse-DNS (PTR) lookup helper.

Used by /api/geo/details to pull the canonical hostname for an IP
when IPinfo's record doesn't carry one. PTR records exist for most
public hosts that operators actually run (mail servers, NTP pool,
DNS resolvers, public APIs) but are missing for many CDN edges.

Implementation: blocking call to `socket.gethostbyaddr` with a short
timeout. Cached in-process so repeat lookups in one session are free.
On any failure (NXDOMAIN, timeout, malformed) we return None — the
caller falls back to whatever IPinfo gave us.
"""

from __future__ import annotations

import logging
import socket
from functools import lru_cache
from typing import Optional

logger = logging.getLogger(__name__)


@lru_cache(maxsize=5000)
def lookup(ip: str) -> Optional[str]:
    """Return the canonical PTR hostname for `ip`, or None.

    `socket.gethostbyaddr` doesn't expose a per-call timeout, so we
    temporarily lower the global default timeout for this call. The
    surrounding try/finally ensures we restore whatever was set before.
    """
    if not ip:
        return None
    prior = socket.getdefaulttimeout()
    try:
        socket.setdefaulttimeout(2.5)
        host, _aliases, _addrs = socket.gethostbyaddr(ip)
        return host or None
    except Exception:
        return None
    finally:
        socket.setdefaulttimeout(prior)
