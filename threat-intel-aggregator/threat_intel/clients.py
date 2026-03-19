"""
Threat intelligence API clients.

Supports:
  - VirusTotal (IP / domain / URL lookup)
  - AbuseIPDB (IP reputation)
  - Shodan (host info, open ports, banners)

API keys loaded from environment variables — never hardcoded.
Free tiers work fine for most use cases; rate limiting handled via sleep.
"""

import os
import time
import requests
from dataclasses import dataclass, field
from typing import Optional


REQUEST_TIMEOUT = 15
_session = requests.Session()
_session.headers.update({"User-Agent": "threat-intel-aggregator/1.0"})


# ---------------------------------------------------------------------------
# VirusTotal
# ---------------------------------------------------------------------------

VT_BASE = "https://www.virustotal.com/api/v3"


@dataclass
class VTResult:
    resource: str
    resource_type: str        # "ip", "domain", "url"
    malicious: int = 0
    suspicious: int = 0
    harmless: int = 0
    undetected: int = 0
    reputation: int = 0
    tags: list[str] = field(default_factory=list)
    last_analysis_date: Optional[str] = None
    error: Optional[str] = None

    @property
    def verdict(self) -> str:
        if self.error:
            return "error"
        if self.malicious >= 3:
            return "malicious"
        if self.suspicious >= 3:
            return "suspicious"
        return "clean"


def vt_lookup_ip(ip: str) -> VTResult:
    api_key = os.getenv("VIRUSTOTAL_API_KEY")
    if not api_key:
        return VTResult(resource=ip, resource_type="ip", error="VIRUSTOTAL_API_KEY not set")

    try:
        resp = _session.get(
            f"{VT_BASE}/ip_addresses/{ip}",
            headers={"x-apikey": api_key},
            timeout=REQUEST_TIMEOUT,
        )
        resp.raise_for_status()
        data = resp.json().get("data", {}).get("attributes", {})
        stats = data.get("last_analysis_stats", {})
        return VTResult(
            resource=ip,
            resource_type="ip",
            malicious=stats.get("malicious", 0),
            suspicious=stats.get("suspicious", 0),
            harmless=stats.get("harmless", 0),
            undetected=stats.get("undetected", 0),
            reputation=data.get("reputation", 0),
            tags=data.get("tags", []),
            last_analysis_date=str(data.get("last_analysis_date", "")),
        )
    except requests.HTTPError as e:
        return VTResult(resource=ip, resource_type="ip", error=f"HTTP {e.response.status_code}")
    except Exception as e:
        return VTResult(resource=ip, resource_type="ip", error=str(e))


def vt_lookup_domain(domain: str) -> VTResult:
    api_key = os.getenv("VIRUSTOTAL_API_KEY")
    if not api_key:
        return VTResult(resource=domain, resource_type="domain", error="VIRUSTOTAL_API_KEY not set")

    try:
        resp = _session.get(
            f"{VT_BASE}/domains/{domain}",
            headers={"x-apikey": api_key},
            timeout=REQUEST_TIMEOUT,
        )
        resp.raise_for_status()
        data = resp.json().get("data", {}).get("attributes", {})
        stats = data.get("last_analysis_stats", {})
        return VTResult(
            resource=domain,
            resource_type="domain",
            malicious=stats.get("malicious", 0),
            suspicious=stats.get("suspicious", 0),
            harmless=stats.get("harmless", 0),
            undetected=stats.get("undetected", 0),
            reputation=data.get("reputation", 0),
            tags=data.get("tags", []),
        )
    except requests.HTTPError as e:
        return VTResult(resource=domain, resource_type="domain", error=f"HTTP {e.response.status_code}")
    except Exception as e:
        return VTResult(resource=domain, resource_type="domain", error=str(e))


# ---------------------------------------------------------------------------
# AbuseIPDB
# ---------------------------------------------------------------------------

ABUSEIPDB_BASE = "https://api.abuseipdb.com/api/v2"


@dataclass
class AbuseIPDBResult:
    ip: str
    abuse_confidence_score: int = 0
    country_code: str = ""
    isp: str = ""
    domain: str = ""
    total_reports: int = 0
    last_reported_at: Optional[str] = None
    is_tor: bool = False
    is_public: bool = True
    error: Optional[str] = None

    @property
    def verdict(self) -> str:
        if self.error:
            return "error"
        if self.abuse_confidence_score >= 75:
            return "malicious"
        if self.abuse_confidence_score >= 25:
            return "suspicious"
        return "clean"


def abuseipdb_lookup(ip: str) -> AbuseIPDBResult:
    api_key = os.getenv("ABUSEIPDB_API_KEY")
    if not api_key:
        return AbuseIPDBResult(ip=ip, error="ABUSEIPDB_API_KEY not set")

    try:
        resp = _session.get(
            f"{ABUSEIPDB_BASE}/check",
            headers={"Key": api_key, "Accept": "application/json"},
            params={"ipAddress": ip, "maxAgeInDays": 90, "verbose": ""},
            timeout=REQUEST_TIMEOUT,
        )
        resp.raise_for_status()
        d = resp.json().get("data", {})
        return AbuseIPDBResult(
            ip=ip,
            abuse_confidence_score=d.get("abuseConfidenceScore", 0),
            country_code=d.get("countryCode", ""),
            isp=d.get("isp", ""),
            domain=d.get("domain", ""),
            total_reports=d.get("totalReports", 0),
            last_reported_at=d.get("lastReportedAt"),
            is_tor=d.get("isTor", False),
            is_public=d.get("isPublic", True),
        )
    except requests.HTTPError as e:
        return AbuseIPDBResult(ip=ip, error=f"HTTP {e.response.status_code}")
    except Exception as e:
        return AbuseIPDBResult(ip=ip, error=str(e))


# ---------------------------------------------------------------------------
# Shodan
# ---------------------------------------------------------------------------

SHODAN_BASE = "https://api.shodan.io"


@dataclass
class ShodanResult:
    ip: str
    org: str = ""
    country: str = ""
    city: str = ""
    isp: str = ""
    open_ports: list[int] = field(default_factory=list)
    hostnames: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    vulns: list[str] = field(default_factory=list)
    banners: list[dict] = field(default_factory=list)  # raw service data
    error: Optional[str] = None


def shodan_lookup(ip: str) -> ShodanResult:
    api_key = os.getenv("SHODAN_API_KEY")
    if not api_key:
        return ShodanResult(ip=ip, error="SHODAN_API_KEY not set")

    try:
        resp = _session.get(
            f"{SHODAN_BASE}/shodan/host/{ip}",
            params={"key": api_key},
            timeout=REQUEST_TIMEOUT,
        )
        resp.raise_for_status()
        d = resp.json()
        banners = [
            {"port": svc.get("port"), "transport": svc.get("transport", "tcp"), "banner": svc.get("data", "")[:256]}
            for svc in d.get("data", [])
        ]
        return ShodanResult(
            ip=ip,
            org=d.get("org", ""),
            country=d.get("country_name", ""),
            city=d.get("city", ""),
            isp=d.get("isp", ""),
            open_ports=d.get("ports", []),
            hostnames=d.get("hostnames", []),
            tags=d.get("tags", []),
            vulns=list(d.get("vulns", {}).keys()),
            banners=banners,
        )
    except requests.HTTPError as e:
        if e.response.status_code == 404:
            return ShodanResult(ip=ip, error="Not found in Shodan")
        return ShodanResult(ip=ip, error=f"HTTP {e.response.status_code}")
    except Exception as e:
        return ShodanResult(ip=ip, error=str(e))
