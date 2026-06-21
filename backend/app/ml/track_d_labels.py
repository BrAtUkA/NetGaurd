"""
Track D — label normalization map.

CIC-IDS-2017 and CIC-IDS-2018 use different naming conventions for the
same attack classes (e.g. CIC2017 uses 'DoS Hulk', CIC2018 uses 'DoS
attacks-Hulk'). Plus there are encoding quirks ('Web Attack ? XSS' with
a replacement character) and tiny classes too small to train as their
own category (Heartbleed=11, SQL Injection=87, Infiltration=36).

This module produces the canonical 9-class taxonomy used throughout
Track D:

    BENIGN, DDoS, DoS, PortScan, BruteForce, Bot, WebAttack,
    Infiltration, Heartbleed (kept for the academic story, even with
    low volume — it's a famous attack)

Anything else gets logged and dropped.
"""

from __future__ import annotations


# Canonical class names used by the model
CANONICAL_CLASSES = [
    "BENIGN",
    "DDoS",
    "DoS",
    "PortScan",
    "BruteForce",
    "Bot",
    "WebAttack",
    "Infiltration",
    "Heartbleed",
]


# Explicit raw-name -> canonical mapping. Anything not in this map
# (after .strip()) gets logged + dropped at load time.
RAW_LABEL_MAP: dict[str, str] = {
    # ---- BENIGN ----
    "BENIGN":  "BENIGN",
    "Benign":  "BENIGN",
    "benign":  "BENIGN",

    # ---- DDoS ----
    "DDoS":                       "DDoS",
    "DDoS attacks-LOIC-HTTP":     "DDoS",
    "DDOS attack-HOIC":           "DDoS",
    "DDOS attack-LOIC-UDP":       "DDoS",

    # ---- DoS ----
    "DoS Hulk":                   "DoS",
    "DoS GoldenEye":              "DoS",
    "DoS slowloris":              "DoS",
    "DoS Slowhttptest":           "DoS",
    "DoS attacks-Hulk":           "DoS",
    "DoS attacks-GoldenEye":      "DoS",
    "DoS attacks-Slowloris":      "DoS",
    "DoS attacks-SlowHTTPTest":   "DoS",

    # ---- PortScan ----
    "PortScan":                   "PortScan",

    # ---- BruteForce ----
    "FTP-Patator":                "BruteForce",
    "SSH-Patator":                "BruteForce",
    "FTP-BruteForce":             "BruteForce",
    "SSH-Bruteforce":             "BruteForce",

    # ---- Bot ----
    "Bot":                        "Bot",

    # ---- WebAttack ----
    "Web Attack ? Brute Force":   "WebAttack",
    "Web Attack ? XSS":           "WebAttack",
    "Web Attack ? Sql Injection": "WebAttack",
    "Brute Force -Web":           "WebAttack",
    "Brute Force -XSS":           "WebAttack",
    "SQL Injection":              "WebAttack",

    # ---- Infiltration ----
    "Infiltration":               "Infiltration",
    "Infilteration":              "Infiltration",

    # ---- Heartbleed ----
    "Heartbleed":                 "Heartbleed",
}


# Labels that are known to be junk (not real data, e.g. header rows
# accidentally concatenated mid-file in CIC-2018). Drop silently.
KNOWN_JUNK_LABELS = {
    "Label",                # CSV header row leaked
    "",
}


def normalize_label(raw: str) -> str | None:
    """
    Returns the canonical class name, or None if the row should be dropped.

    Handles the "Web Attack ? X" encoding by also trying:
      - direct lookup
      - stripped lookup
      - lookup with replacement chars normalized
    """
    if raw is None:
        return None
    s = str(raw).strip()
    if s in KNOWN_JUNK_LABELS:
        return None
    if s in RAW_LABEL_MAP:
        return RAW_LABEL_MAP[s]
    # Try replacement-character normalization (some CSV files have utf-8
    # decoding artifacts like '�' instead of the original 'â\x80\x93' dash)
    s2 = s.replace("�", "?").replace("â\x80\x93", "?")
    if s2 in RAW_LABEL_MAP:
        return RAW_LABEL_MAP[s2]
    # Try lowercase
    for k, v in RAW_LABEL_MAP.items():
        if k.lower() == s.lower():
            return v
    return None  # unknown -> drop
