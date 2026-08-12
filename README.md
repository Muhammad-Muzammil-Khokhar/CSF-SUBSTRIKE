# CSF-SubStrike

**High-speed asynchronous subdomain enumerator with integrated subdomain takeover detection.**

Built by [Cyber Squad Forge](https://github.com/Muhammad-Muzammil-Khokhar) — Engr. Muhammad Muzammil Khokhar

---

## ⚠️ Legal Disclaimer

CSF-SubStrike is intended **strictly for authorized security assessments and bug bounty engagements**. Enumerating subdomains and probing for takeover conditions against assets you do not own or lack **written authorization** to test is illegal in most jurisdictions. You are solely responsible for ensuring you have proper scope and permission before use.

---

## Features

- ⚡ **Fully asynchronous** scanning (`asyncio` + `aiohttp`) for high-speed enumeration
- 🔍 Subdomain discovery via wordlist brute-forcing or a pre-built host list
- 🌐 DNS resolution (A + CNAME records) with dangling-CNAME detection
- 🎯 Subdomain takeover fingerprinting across **30+ cloud/SaaS providers**, including AWS S3, CloudFront, GitHub Pages, Heroku, Azure, Shopify, Netlify, Vercel, Zendesk, and more
- 📊 Three-tier confidence rating: `CONFIRMED`, `LIKELY`, `POSSIBLE`
- 🖥️ Live terminal output with progress bar and colorized findings (via `rich`)
- 📄 Structured JSON report export
- 🎛️ Tunable concurrency and per-request timeout

## Installation

```bash
git clone https://github.com/Muhammad-Muzammil-Khokhar/CSF-SUBSTRIKE.git
cd CSF-SubStrike
pip install aiohttp dnspython rich --break-system-packages
```

**Requirements:** Python 3.9+

## Usage

```bash
# Brute-force using the built-in default wordlist
python3 csf_substrike.py -d example.com
```
```bash
# Brute-force with a custom wordlist and save results
python3 csf_substrike.py -d example.com -w wordlist.txt -o results.json
```
```bash
# Test a pre-built list of full subdomains directly
python3 csf_substrike.py -d example.com --list subs.txt -c 200 --confirm-only
```

### Options

| Flag | Description |
|---|---|
| `-d`, `--domain` | Target base domain (required), e.g. `example.com` |
| `-w`, `--wordlist` | Path to a subdomain-prefix wordlist (one word per line) |
| `-l`, `--list` | Path to a file of full subdomains to test directly, bypassing `-d`/`-w` combination |
| `-o`, `--output` | Path to write JSON results |
| `-c`, `--concurrency` | Maximum concurrent requests (default: 100) |
| `-t`, `--timeout` | Per-request HTTP timeout in seconds (default: 8.0) |
| `--confirm-only` | Only display/save `CONFIRMED` and `LIKELY` findings |
| `--quiet` | Suppress banner and per-host live alerts, print summary only |

> For proper coverage, supply a real wordlist such as SecLists' `subdomains-top1million-*.txt`. The built-in default list is intentionally small.

## How It Works

1. Builds candidate FQDNs from a wordlist (or accepts a pre-built list).
2. Resolves each host's `A` and `CNAME` records concurrently.
3. Probes live hosts over HTTPS/HTTP and matches the response body/status against a fingerprint database of known "unclaimed resource" pages.
4. Flags dangling CNAMEs pointing at takeover-prone providers even when the HTTP probe fails outright.
5. Assigns a confidence level to each finding and prints a live summary table.

### Confidence Levels

- **CONFIRMED** — HTTP response body matches a known unclaimed-resource fingerprint
- **LIKELY** — CNAME points to a known takeover-prone provider, but body fingerprint didn't match exactly
- **POSSIBLE** — CNAME target itself fails to resolve (classic dangling-CNAME setup), but no live HTTP confirmation

## Sample JSON Output

```json
{
  "target": "example.com",
  "generated_at": "2026-08-12T10:00:00+00:00",
  "tool": "CSF-SubStrike",
  "total_tested": 87,
  "vulnerable_count": 1,
  "results": [
    {
      "subdomain": "old-shop.example.com",
      "resolves": true,
      "cname": "old-shop.myshopify.com",
      "confidence": "CONFIRMED",
      "service": "Shopify",
      "evidence": "Sorry, this shop is currently unavailable"
    }
  ]
}
```

## License

MIT — feel free to fork, modify, and contribute, provided use stays within authorized, legal security testing.

## Author

**Engr. Muhammad Muzammil Khokhar**
Founder & CEO, Cyber Squad Forge (CSF)
