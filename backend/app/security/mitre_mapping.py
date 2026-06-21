"""
NetGuard - MITRE ATT&CK mapping and severity scoring.

Single source of truth for the cyber-security side of every alert. The
mapping links each NetGuard attack category to:
    1. A MITRE ATT&CK tactic (the "why" — what stage of the attack)
    2. A MITRE technique ID + name (the "what" — the technique used)
    3. A short attacker-action description for the dashboard alert panel
    4. A severity tier (LOW / MEDIUM / HIGH / CRITICAL) for sorting/filtering

Categories include the 8 classification labels (BENIGN, DoS, DDoS, PortScan,
BruteForce, Bot, WebAttack, Infiltration) plus two synthetic categories
the inference engine can emit:
    ANOMALY        - K-Means anomaly score fired but supervised models said benign
    UNKNOWN_ATTACK - binary gate fired but multi-class confidence too low
                     to pin a specific category

References:
    https://attack.mitre.org/tactics/enterprise/
    https://attack.mitre.org/techniques/enterprise/
"""

from __future__ import annotations

from dataclasses import dataclass


# ---------------------------------------------------------------------------
# Severity tiers
# ---------------------------------------------------------------------------

class Severity:
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

    ORDER = (LOW, MEDIUM, HIGH, CRITICAL)


# ---------------------------------------------------------------------------
# Per-category mapping
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class MitreEntry:
    """Cyber-security context for one alert category."""
    category: str
    tactic: str | None              # MITRE tactic name (None for benign / unknown)
    technique_id: str | None        # e.g. "T1498"
    technique_name: str | None      # e.g. "Network Denial of Service"
    description: str                # 1-line attacker-action description for UI
    severity: str                   # one of Severity.* constants
    reference_url: str | None = None  # link to MITRE technique page


# Keys must match the inference engine's emitted category strings exactly.
MITRE_MAP: dict[str, MitreEntry] = {
    # ---------- 8 supervised classes ----------
    "BENIGN": MitreEntry(
        category="BENIGN",
        tactic=None,
        technique_id=None,
        technique_name=None,
        description="Normal network traffic.",
        severity=Severity.LOW,
    ),

    "DoS": MitreEntry(
        category="DoS",
        tactic="Impact",
        technique_id="T1499",
        technique_name="Endpoint Denial of Service",
        description=(
            "Single-source resource exhaustion targeting an application or "
            "service (e.g. Slowloris, Hulk, GoldenEye). Attacker overwhelms "
            "an endpoint by holding connections open or flooding it with "
            "expensive requests."
        ),
        severity=Severity.CRITICAL,
        reference_url="https://attack.mitre.org/techniques/T1499/",
    ),

    "DDoS": MitreEntry(
        category="DDoS",
        tactic="Impact",
        technique_id="T1498",
        technique_name="Network Denial of Service",
        description=(
            "Distributed network-layer flooding. Many source IPs simultaneously "
            "saturate the target's network capacity (e.g. UDP/SYN flood, "
            "amplification attacks, LOIC/HOIC botnets)."
        ),
        severity=Severity.CRITICAL,
        reference_url="https://attack.mitre.org/techniques/T1498/",
    ),

    "PortScan": MitreEntry(
        category="PortScan",
        tactic="Discovery",
        technique_id="T1046",
        technique_name="Network Service Discovery",
        description=(
            "Reconnaissance via port enumeration. Attacker probes a host's "
            "open ports to identify services, OS fingerprint, and vulnerable "
            "endpoints (e.g. nmap -sS, masscan)."
        ),
        severity=Severity.LOW,
        reference_url="https://attack.mitre.org/techniques/T1046/",
    ),

    "BruteForce": MitreEntry(
        category="BruteForce",
        tactic="Credential Access",
        technique_id="T1110",
        technique_name="Brute Force",
        description=(
            "Repeated authentication attempts against a service "
            "(SSH/FTP/HTTP/RDP). Attacker tries many credential combinations "
            "to gain access (e.g. hydra, patator, medusa)."
        ),
        severity=Severity.MEDIUM,
        reference_url="https://attack.mitre.org/techniques/T1110/",
    ),

    "Bot": MitreEntry(
        category="Bot",
        tactic="Command and Control",
        technique_id="T1071",
        technique_name="Application Layer Protocol",
        description=(
            "Malware command-and-control traffic. Compromised host beacons "
            "to a C2 server over an application-layer protocol (often HTTP/HTTPS) "
            "to receive instructions or exfiltrate data."
        ),
        severity=Severity.HIGH,
        reference_url="https://attack.mitre.org/techniques/T1071/",
    ),

    "WebAttack": MitreEntry(
        category="WebAttack",
        tactic="Initial Access",
        technique_id="T1190",
        technique_name="Exploit Public-Facing Application",
        description=(
            "Attack against a public-facing web application (SQL injection, "
            "XSS, command injection, or web-form brute force). Attacker "
            "exploits application-level vulnerabilities to gain footholds."
        ),
        severity=Severity.HIGH,
        reference_url="https://attack.mitre.org/techniques/T1190/",
    ),

    "Infiltration": MitreEntry(
        category="Infiltration",
        tactic="Lateral Movement",
        technique_id="T1021",
        technique_name="Remote Services",
        description=(
            "Post-compromise lateral movement using legitimate remote-access "
            "services (RDP, SSH, SMB, WinRM). The traffic mimics benign "
            "administrative activity, which is why detection is unusually hard."
        ),
        severity=Severity.HIGH,
        reference_url="https://attack.mitre.org/techniques/T1021/",
    ),

    # ---------- Synthetic categories the inference engine can emit ----------

    "ANOMALY": MitreEntry(
        category="ANOMALY",
        tactic="Discovery",  # closest tactic — anomalies often precede something
        technique_id=None,   # no specific technique
        technique_name="Anomalous behaviour (unsupervised flag)",
        description=(
            "Flow features deviate from the trained benign manifold "
            "(K-Means anomaly distance above threshold). Could be a novel "
            "attack pattern, a misconfigured app, or unusual but benign "
            "traffic — manual inspection recommended."
        ),
        severity=Severity.LOW,
    ),

    "UNKNOWN_ATTACK": MitreEntry(
        category="UNKNOWN_ATTACK",
        tactic=None,         # binary gate fired without category attribution
        technique_id=None,
        technique_name="Attack of indeterminate type",
        description=(
            "Binary attack-vs-benign classifier flagged this flow with high "
            "confidence, but the multi-class category model couldn't attribute "
            "a specific attack type. Often a novel or hybrid attack — "
            "manual inspection recommended."
        ),
        severity=Severity.MEDIUM,
    ),
}


# ---------------------------------------------------------------------------
# Public helpers
# ---------------------------------------------------------------------------

def get_mitre_entry(category: str) -> MitreEntry:
    """Return the MitreEntry for a category, falling back to a generic UNKNOWN_ATTACK entry."""
    return MITRE_MAP.get(category, MITRE_MAP["UNKNOWN_ATTACK"])


def severity_of(category: str) -> str:
    """Convenience: just the severity string."""
    return get_mitre_entry(category).severity


def all_attack_categories() -> list[str]:
    """Every non-benign category we recognise (for dashboard filters)."""
    return [k for k in MITRE_MAP.keys() if k != "BENIGN"]
