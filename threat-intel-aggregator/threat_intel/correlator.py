"""
Correlates results from multiple threat intel sources into a unified report.

The idea: no single feed is reliable on its own. Cross-referencing VT + AbuseIPDB
+ Shodan gives a much better signal. Inspired by the kind of triage you'd do
manually when an IP keeps appearing in WAF logs and you want to know if it's
a legit scanner, a bot network, or something worth escalating.
"""

from dataclasses import dataclass, field
from typing import Optional

from .clients import VTResult, AbuseIPDBResult, ShodanResult


SEVERITY_THRESHOLDS = {
    "critical": 3,   # malicious from 3+ sources
    "high":     2,
    "medium":   1,
    "low":      0,
}


@dataclass
class CorrelatedReport:
    target: str
    target_type: str       # "ip" or "domain"
    vt: Optional[VTResult] = None
    abuse: Optional[AbuseIPDBResult] = None
    shodan: Optional[ShodanResult] = None
    verdict: str = "unknown"
    severity: str = "info"
    risk_score: int = 0    # 0–100
    indicators: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def correlate(
    target: str,
    vt: Optional[VTResult] = None,
    abuse: Optional[AbuseIPDBResult] = None,
    shodan: Optional[ShodanResult] = None,
) -> CorrelatedReport:
    target_type = "ip" if _is_ip(target) else "domain"
    report = CorrelatedReport(target=target, target_type=target_type, vt=vt, abuse=abuse, shodan=shodan)

    malicious_sources = 0
    suspicious_sources = 0

    # --- VirusTotal ---
    if vt and not vt.error:
        if vt.verdict == "malicious":
            malicious_sources += 1
            report.indicators.append(f"VT: {vt.malicious} engines flagged as malicious")
        elif vt.verdict == "suspicious":
            suspicious_sources += 1
            report.indicators.append(f"VT: {vt.suspicious} engines flagged as suspicious")
        if vt.tags:
            report.notes.append(f"VT tags: {', '.join(vt.tags)}")
        if vt.reputation < -10:
            report.indicators.append(f"VT reputation score: {vt.reputation} (poor)")

    # --- AbuseIPDB ---
    if abuse and not abuse.error:
        if abuse.verdict == "malicious":
            malicious_sources += 1
            report.indicators.append(
                f"AbuseIPDB: {abuse.abuse_confidence_score}% confidence, {abuse.total_reports} reports"
            )
        elif abuse.verdict == "suspicious":
            suspicious_sources += 1
            report.indicators.append(f"AbuseIPDB: {abuse.abuse_confidence_score}% confidence score")
        if abuse.is_tor:
            report.indicators.append("AbuseIPDB: IP is a known Tor exit node")
            suspicious_sources += 1
        if abuse.last_reported_at:
            report.notes.append(f"Last abuse report: {abuse.last_reported_at}")
        if abuse.isp:
            report.notes.append(f"ISP: {abuse.isp} ({abuse.country_code})")

    # --- Shodan ---
    if shodan and not shodan.error:
        if shodan.vulns:
            malicious_sources += 1  # host is actively running vulnerable software
            report.indicators.append(f"Shodan: {len(shodan.vulns)} CVE(s) associated: {', '.join(shodan.vulns[:5])}")
        if shodan.tags:
            report.notes.append(f"Shodan tags: {', '.join(shodan.tags)}")
        if shodan.open_ports:
            report.notes.append(f"Open ports (Shodan): {shodan.open_ports[:10]}")
        # Risky open services
        risky_ports = {23: "Telnet", 3389: "RDP", 5900: "VNC", 6379: "Redis (unauthenticated?)", 9200: "Elasticsearch"}
        for port in shodan.open_ports:
            if port in risky_ports:
                report.indicators.append(f"Shodan: {risky_ports[port]} (:{port}) exposed to internet")

    # --- Verdict and scoring ---
    report.risk_score = min(100, malicious_sources * 35 + suspicious_sources * 15)
    if malicious_sources >= 2 or report.risk_score >= 70:
        report.verdict = "malicious"
        report.severity = "high"
    elif malicious_sources == 1 or suspicious_sources >= 2 or report.risk_score >= 40:
        report.verdict = "suspicious"
        report.severity = "medium"
    elif suspicious_sources == 1 or report.risk_score > 0:
        report.verdict = "low_risk"
        report.severity = "low"
    else:
        report.verdict = "clean"
        report.severity = "info"

    return report


def _is_ip(s: str) -> bool:
    parts = s.split(".")
    if len(parts) != 4:
        return False
    try:
        return all(0 <= int(p) <= 255 for p in parts)
    except ValueError:
        return False
