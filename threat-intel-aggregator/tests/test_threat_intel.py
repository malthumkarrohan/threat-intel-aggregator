"""
Tests for threat intel clients and correlator.
All API calls are mocked — no real network requests.
"""

import pytest
from unittest.mock import patch, MagicMock

from threat_intel.clients import (
    VTResult, AbuseIPDBResult, ShodanResult,
    vt_lookup_ip, abuseipdb_lookup, shodan_lookup,
)
from threat_intel.correlator import correlate, _is_ip


# ---------------------------------------------------------------------------
# _is_ip
# ---------------------------------------------------------------------------

def test_is_ip_valid():
    assert _is_ip("192.168.1.1") is True
    assert _is_ip("8.8.8.8") is True
    assert _is_ip("0.0.0.0") is True


def test_is_ip_invalid():
    assert _is_ip("example.com") is False
    assert _is_ip("999.999.999.999") is False
    assert _is_ip("not-an-ip") is False
    assert _is_ip("192.168.1") is False


# ---------------------------------------------------------------------------
# VirusTotal client (mocked)
# ---------------------------------------------------------------------------

def _mock_vt_response(malicious=5, suspicious=1, harmless=60):
    mock_resp = MagicMock()
    mock_resp.json.return_value = {
        "data": {
            "attributes": {
                "last_analysis_stats": {
                    "malicious": malicious,
                    "suspicious": suspicious,
                    "harmless": harmless,
                    "undetected": 10,
                },
                "reputation": -20,
                "tags": ["malware", "botnet"],
            }
        }
    }
    mock_resp.raise_for_status = MagicMock()
    return mock_resp


def test_vt_lookup_ip_malicious(monkeypatch):
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "test-key")
    with patch("threat_intel.clients._session") as mock_session:
        mock_session.get.return_value = _mock_vt_response(malicious=10)
        result = vt_lookup_ip("1.2.3.4")
    assert result.malicious == 10
    assert result.verdict == "malicious"
    assert "botnet" in result.tags


def test_vt_lookup_ip_clean(monkeypatch):
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "test-key")
    with patch("threat_intel.clients._session") as mock_session:
        mock_session.get.return_value = _mock_vt_response(malicious=0, suspicious=0, harmless=70)
        result = vt_lookup_ip("8.8.8.8")
    assert result.verdict == "clean"


def test_vt_missing_api_key(monkeypatch):
    monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)
    result = vt_lookup_ip("1.2.3.4")
    assert result.error is not None
    assert "VIRUSTOTAL_API_KEY" in result.error


# ---------------------------------------------------------------------------
# AbuseIPDB client (mocked)
# ---------------------------------------------------------------------------

def _mock_abuse_response(score=85, reports=120, isp="Some Hosting", tor=False):
    mock_resp = MagicMock()
    mock_resp.json.return_value = {
        "data": {
            "abuseConfidenceScore": score,
            "totalReports": reports,
            "isp": isp,
            "countryCode": "US",
            "domain": "somehosting.com",
            "isTor": tor,
            "isPublic": True,
            "lastReportedAt": "2024-01-15T12:00:00+00:00",
        }
    }
    mock_resp.raise_for_status = MagicMock()
    return mock_resp


def test_abuseipdb_malicious(monkeypatch):
    monkeypatch.setenv("ABUSEIPDB_API_KEY", "test-key")
    with patch("threat_intel.clients._session") as mock_session:
        mock_session.get.return_value = _mock_abuse_response(score=90)
        result = abuseipdb_lookup("1.2.3.4")
    assert result.verdict == "malicious"
    assert result.abuse_confidence_score == 90


def test_abuseipdb_tor_flagged(monkeypatch):
    monkeypatch.setenv("ABUSEIPDB_API_KEY", "test-key")
    with patch("threat_intel.clients._session") as mock_session:
        mock_session.get.return_value = _mock_abuse_response(score=10, tor=True)
        result = abuseipdb_lookup("1.2.3.4")
    assert result.is_tor is True


def test_abuseipdb_clean(monkeypatch):
    monkeypatch.setenv("ABUSEIPDB_API_KEY", "test-key")
    with patch("threat_intel.clients._session") as mock_session:
        mock_session.get.return_value = _mock_abuse_response(score=0, reports=0)
        result = abuseipdb_lookup("8.8.8.8")
    assert result.verdict == "clean"


# ---------------------------------------------------------------------------
# Correlator
# ---------------------------------------------------------------------------

def test_correlate_all_clean():
    vt = VTResult(resource="1.2.3.4", resource_type="ip", malicious=0, suspicious=0, harmless=70)
    abuse = AbuseIPDBResult(ip="1.2.3.4", abuse_confidence_score=0, total_reports=0)
    shodan = ShodanResult(ip="1.2.3.4", org="Cloudflare", open_ports=[80, 443])
    report = correlate("1.2.3.4", vt=vt, abuse=abuse, shodan=shodan)
    assert report.verdict == "clean"
    assert report.risk_score == 0


def test_correlate_vt_malicious():
    vt = VTResult(resource="1.2.3.4", resource_type="ip", malicious=15, suspicious=3, harmless=5, reputation=-30)
    report = correlate("1.2.3.4", vt=vt)
    assert report.verdict in ("malicious", "suspicious")
    assert report.risk_score > 0
    assert any("VT" in ind for ind in report.indicators)


def test_correlate_multiple_malicious_sources():
    vt = VTResult(resource="1.2.3.4", resource_type="ip", malicious=10, suspicious=2)
    abuse = AbuseIPDBResult(ip="1.2.3.4", abuse_confidence_score=90, total_reports=200)
    report = correlate("1.2.3.4", vt=vt, abuse=abuse)
    assert report.verdict == "malicious"
    assert report.severity == "high"
    assert report.risk_score >= 70


def test_correlate_shodan_vulns():
    shodan = ShodanResult(
        ip="1.2.3.4",
        vulns=["CVE-2021-44228", "CVE-2022-0847"],
        open_ports=[80, 443, 9200],
    )
    report = correlate("1.2.3.4", shodan=shodan)
    assert any("CVE" in ind for ind in report.indicators)
    assert any("Elasticsearch" in ind for ind in report.indicators)


def test_correlate_tor_exit_node():
    abuse = AbuseIPDBResult(ip="1.2.3.4", abuse_confidence_score=5, total_reports=2, is_tor=True)
    report = correlate("1.2.3.4", abuse=abuse)
    assert any("Tor" in ind for ind in report.indicators)


def test_correlate_no_sources():
    report = correlate("1.2.3.4")
    assert report.verdict == "unknown" or report.verdict == "clean"
    assert report.risk_score == 0


def test_correlate_domain():
    vt = VTResult(resource="evil.example.com", resource_type="domain", malicious=8)
    report = correlate("evil.example.com", vt=vt)
    assert report.target_type == "domain"
    assert report.verdict in ("malicious", "suspicious")
