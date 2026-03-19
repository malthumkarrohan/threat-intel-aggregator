#!/usr/bin/env python3
"""
threat-intel-aggregator CLI

Looks up IPs or domains across VirusTotal, AbuseIPDB, and Shodan,
then correlates results into a unified risk report.

Usage:
  python -m threat_intel 8.8.8.8
  python -m threat_intel example.com --sources vt,abuse
  python -m threat_intel --bulk targets.txt --format json
  python -m threat_intel 1.2.3.4 --format json | jq .verdict

Environment variables (set before running):
  VIRUSTOTAL_API_KEY
  ABUSEIPDB_API_KEY
  SHODAN_API_KEY
"""

import argparse
import json
import os
import sys
import time
from pathlib import Path

from .clients import vt_lookup_ip, vt_lookup_domain, abuseipdb_lookup, shodan_lookup
from .correlator import correlate, CorrelatedReport, _is_ip


USE_COLOR = sys.stdout.isatty()
RESET = "\033[0m"
BOLD = "\033[1m"

SEVERITY_COLOR = {
    "high":   "\033[91m",
    "medium": "\033[93m",
    "low":    "\033[94m",
    "info":   "\033[37m",
}

VERDICT_COLOR = {
    "malicious":  "\033[91m",
    "suspicious": "\033[93m",
    "low_risk":   "\033[94m",
    "clean":      "\033[92m",
    "unknown":    "\033[37m",
}


def _c(text: str, color: str) -> str:
    return f"{color}{text}{RESET}" if USE_COLOR else text


def _check_env() -> None:
    missing = []
    for var in ("VIRUSTOTAL_API_KEY", "ABUSEIPDB_API_KEY", "SHODAN_API_KEY"):
        if not os.getenv(var):
            missing.append(var)
    if missing:
        print(f"[warn] Missing API keys: {', '.join(missing)}. Those sources will be skipped.", file=sys.stderr)


def lookup(target: str, sources: set[str]) -> CorrelatedReport:
    is_ip = _is_ip(target)

    vt = None
    abuse = None
    shodan = None

    if "vt" in sources:
        print(f"  → VirusTotal...", file=sys.stderr, end=" ", flush=True)
        vt = vt_lookup_ip(target) if is_ip else vt_lookup_domain(target)
        print("done", file=sys.stderr)
        time.sleep(0.25)  # VT free tier: 4 req/min

    if "abuse" in sources and is_ip:
        print(f"  → AbuseIPDB...", file=sys.stderr, end=" ", flush=True)
        abuse = abuseipdb_lookup(target)
        print("done", file=sys.stderr)

    if "shodan" in sources and is_ip:
        print(f"  → Shodan...", file=sys.stderr, end=" ", flush=True)
        shodan = shodan_lookup(target)
        print("done", file=sys.stderr)

    return correlate(target, vt=vt, abuse=abuse, shodan=shodan)


def print_terminal(report: CorrelatedReport) -> None:
    print()
    print(_c(f"  Threat Intel Report — {report.target}", BOLD))
    print(f"  Type    : {report.target_type}")

    verdict_str = _c(report.verdict.upper(), VERDICT_COLOR.get(report.verdict, ""))
    sev_str = _c(report.severity.upper(), SEVERITY_COLOR.get(report.severity, ""))
    print(f"  Verdict : {verdict_str}")
    print(f"  Severity: {sev_str}")
    print(f"  Score   : {report.risk_score}/100")
    print()

    if report.indicators:
        print(_c("  Indicators:", BOLD))
        for ind in report.indicators:
            print(f"    • {ind}")
        print()

    if report.notes:
        print(_c("  Context:", BOLD))
        for note in report.notes:
            print(f"    {note}")
        print()

    # Per-source summary
    if report.vt and not report.vt.error:
        vt = report.vt
        print(f"  VirusTotal : {vt.malicious} malicious / {vt.suspicious} suspicious / {vt.harmless} harmless")
    elif report.vt and report.vt.error:
        print(f"  VirusTotal : error — {report.vt.error}")

    if report.abuse and not report.abuse.error:
        a = report.abuse
        print(f"  AbuseIPDB  : {a.abuse_confidence_score}% confidence, {a.total_reports} reports, ISP: {a.isp}")
    elif report.abuse and report.abuse.error:
        print(f"  AbuseIPDB  : error — {report.abuse.error}")

    if report.shodan and not report.shodan.error:
        s = report.shodan
        print(f"  Shodan     : {len(s.open_ports)} open ports, {len(s.vulns)} CVE(s), org: {s.org}")
    elif report.shodan and report.shodan.error:
        print(f"  Shodan     : {report.shodan.error}")

    print()


def print_json_output(report: CorrelatedReport) -> None:
    def _vt(r):
        if not r:
            return None
        return {"malicious": r.malicious, "suspicious": r.suspicious, "verdict": r.verdict, "error": r.error}

    def _abuse(r):
        if not r:
            return None
        return {"score": r.abuse_confidence_score, "reports": r.total_reports, "isp": r.isp, "is_tor": r.is_tor, "error": r.error}

    def _shodan(r):
        if not r:
            return None
        return {"open_ports": r.open_ports, "vulns": r.vulns, "org": r.org, "tags": r.tags, "error": r.error}

    out = {
        "target": report.target,
        "type": report.target_type,
        "verdict": report.verdict,
        "severity": report.severity,
        "risk_score": report.risk_score,
        "indicators": report.indicators,
        "notes": report.notes,
        "sources": {
            "virustotal": _vt(report.vt),
            "abuseipdb": _abuse(report.abuse),
            "shodan": _shodan(report.shodan),
        },
    }
    print(json.dumps(out, indent=2))


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="threat-intel",
        description="Aggregate threat intelligence from VirusTotal, AbuseIPDB, and Shodan.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
environment variables:
  VIRUSTOTAL_API_KEY   - VirusTotal API key (free tier works)
  ABUSEIPDB_API_KEY    - AbuseIPDB API key (free tier works)
  SHODAN_API_KEY       - Shodan API key

examples:
  %(prog)s 8.8.8.8
  %(prog)s malicious-domain.example --sources vt
  %(prog)s 1.2.3.4 --format json
  %(prog)s --bulk ips.txt --format json > results.json
        """,
    )
    group = p.add_mutually_exclusive_group(required=True)
    group.add_argument("target", nargs="?", help="IP address or domain to look up")
    group.add_argument("--bulk", metavar="FILE", help="File with one IP/domain per line")
    p.add_argument(
        "--sources",
        default="vt,abuse,shodan",
        help="Comma-separated sources to query: vt,abuse,shodan (default: all)",
    )
    p.add_argument("--format", choices=["terminal", "json"], default="terminal")
    return p


def main() -> None:
    args = build_parser().parse_args()
    sources = set(s.strip() for s in args.sources.split(","))
    _check_env()

    targets = []
    if args.bulk:
        path = Path(args.bulk)
        if not path.exists():
            print(f"[error] File not found: {path}", file=sys.stderr)
            sys.exit(1)
        targets = [line.strip() for line in path.read_text().splitlines() if line.strip()]
    else:
        targets = [args.target]

    reports = []
    for i, target in enumerate(targets):
        print(f"[{i+1}/{len(targets)}] Looking up: {target}", file=sys.stderr)
        report = lookup(target, sources)
        reports.append(report)
        if len(targets) > 1:
            time.sleep(1)  # be kind to APIs in bulk mode

    if args.format == "json":
        if len(reports) == 1:
            print_json_output(reports[0])
        else:
            print(json.dumps([json.loads(_report_to_json(r)) for r in reports], indent=2))
    else:
        for r in reports:
            print_terminal(r)

    if any(r.verdict == "malicious" for r in reports):
        sys.exit(2)


def _report_to_json(report: CorrelatedReport) -> str:
    import io
    old_stdout = sys.stdout
    sys.stdout = io.StringIO()
    print_json_output(report)
    result = sys.stdout.getvalue()
    sys.stdout = old_stdout
    return result


if __name__ == "__main__":
    main()
