# threat-intel-aggregator

Looks up IPs and domains across VirusTotal, AbuseIPDB, and Shodan, then correlates the results into a unified risk verdict. Useful when an IP keeps appearing in WAF logs and you want to quickly triage whether it's a known bad actor, a Tor exit node, running vulnerable software, or just a noisy scanner.

## Sources

| Source | What it provides | Free tier? |
|---|---|---|
| VirusTotal | AV engine detections, community scores, tags | Yes (4 req/min) |
| AbuseIPDB | Abuse confidence score, ISP, Tor flag, report history | Yes (1000 req/day) |
| Shodan | Open ports, banners, CVEs, org info | Yes (limited) |

## Install

```bash
git clone https://github.com/yourusername/threat-intel-aggregator.git
cd threat-intel-aggregator
pip install -r requirements.txt
```

## Setup

```bash
export VIRUSTOTAL_API_KEY="your-key-here"
export ABUSEIPDB_API_KEY="your-key-here"
export SHODAN_API_KEY="your-key-here"
```

Add these to your `.bashrc` / `.zshrc` or use a `.env` file with `python-dotenv`.

## Usage

```bash
# Single IP
python -m threat_intel 1.2.3.4

# Domain lookup (VT only — AbuseIPDB and Shodan are IP-only)
python -m threat_intel malicious.example.com

# Specific sources only
python -m threat_intel 1.2.3.4 --sources vt,abuse

# JSON output
python -m threat_intel 1.2.3.4 --format json | jq '.verdict'

# Bulk mode — one IP/domain per line
python -m threat_intel --bulk suspicious_ips.txt --format json > results.json
```

## Example Output

```
  Threat Intel Report — 185.220.101.45
  Type    : ip
  Verdict : MALICIOUS
  Severity: HIGH
  Score   : 70/100

  Indicators:
    • VT: 12 engines flagged as malicious
    • AbuseIPDB: 95% confidence, 847 reports
    • AbuseIPDB: IP is a known Tor exit node

  Context:
    VT tags: tor, scanner
    ISP: Frantech Solutions (NL)
    Last abuse report: 2024-01-14T08:22:11+00:00
    Open ports (Shodan): [80, 443, 9001, 9030]

  VirusTotal : 12 malicious / 2 suspicious / 58 harmless
  AbuseIPDB  : 95% confidence, 847 reports, ISP: Frantech Solutions
  Shodan     : 4 open ports, 0 CVE(s), org: Frantech Solutions
```

## Notes

- Rate limiting: VT free tier allows 4 requests/minute. Bulk mode adds a 1s delay between targets.
- AbuseIPDB and Shodan are IP-only; domain lookups only query VirusTotal.
- Risk score (0–100) is a rough relative signal, not a compliance metric.
- For WAF integration: use `--format json` and pipe results into your toolchain. High-confidence malicious IPs can be fed into WAF ACL blocklists or bot protection rules via API.
- Exit code 2 if any target is flagged as malicious — useful in CI/CD pipelines or cron jobs.

## Running Tests

```bash
pytest tests/ -v
```

All tests are mocked — no real API calls made during testing.

## Author

Rohan — [github.com/yourusername](https://github.com/yourusername)
