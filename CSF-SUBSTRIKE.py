#!/usr/bin/env python3
"""
CSF-SubStrike
=============
High-speed asynchronous subdomain enumerator with integrated
Subdomain Takeover detection.

Author : Cyber Squad Forge (Engr. Muhammad Muzammil Khokhar)
Usage  : Authorized security assessments and bug bounty engagements ONLY.
         Enumerating subdomains and probing for takeover conditions against
         assets you do not own or lack written authorization to test is
         illegal in most jurisdictions. You are responsible for scope.

Requirements:
    pip install aiohttp dnspython rich --break-system-packages

Example:
    python3 csf_substrike.py -d example.com -w wordlist.txt -o results.json
    python3 csf_substrike.py -d example.com --list subs.txt -c 200 --confirm-only
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
import time
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Optional

try:
    import aiohttp
except ImportError:
    print("[!] Missing dependency 'aiohttp'. Install with:")
    print("    pip install aiohttp dnspython rich --break-system-packages")
    sys.exit(1)

try:
    import dns.asyncresolver
    import dns.resolver
    import dns.exception
except ImportError:
    print("[!] Missing dependency 'dnspython'. Install with:")
    print("    pip install aiohttp dnspython rich --break-system-packages")
    sys.exit(1)

try:
    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel
    from rich.progress import (
        Progress,
        BarColumn,
        TextColumn,
        TimeElapsedColumn,
        MofNCompleteColumn,
    )
    from rich.rule import Rule
except ImportError:
    print("[!] Missing dependency 'rich'. Install with:")
    print("    pip install aiohttp dnspython rich --break-system-packages")
    sys.exit(1)

console = Console()

BANNER = r"""
[bold cyan]
   ____ ____  _____       ____        _     ____ _        _ _
  / ___/ ___||  ___|_ _  / ___| _   _| |__ / ___| |_ _ __(_) | _____
 | |   \___ \| |_ / _` | \___ \| | | | '_ \\___ \ __| '__| | |/ / _ \
 | |___ ___) |  _| (_| |  ___) | |_| | |_) |___) | |_| |  | |   <  __/
  \____|____/|_|  \__,_| |____/ \__,_|_.__/____/ \__|_|  |_|_|\_\___|
[/bold cyan]
[dim]           Async Subdomain Enumeration + Takeover Detection[/dim]
[dim]                     Cyber Squad Forge — CSF Toolkit[/dim]
"""

# ---------------------------------------------------------------------------
# Fingerprint database
# Each entry maps a cloud/service provider to:
#   cname        -> substrings that identify the provider in a CNAME chain
#   fingerprint  -> substrings found in the HTTP body of an unclaimed/NXDOMAIN
#                   response for that provider
#   http_status  -> status codes commonly seen on the unclaimed page (optional,
#                   used only as a weak corroborating signal)
# ---------------------------------------------------------------------------
FINGERPRINTS: dict[str, dict] = {
    "AWS S3": {
        "cname": ["s3.amazonaws.com", "s3-website", "s3.dualstack"],
        "fingerprint": ["NoSuchBucket", "The specified bucket does not exist"],
        "http_status": [404],
    },
    "AWS/Cloudfront": {
        "cname": ["cloudfront.net"],
        "fingerprint": ["Bad request", "ERROR: The request could not be satisfied"],
        "http_status": [403, 404],
    },
    "GitHub Pages": {
        "cname": ["github.io", "github.map.fastly.net"],
        "fingerprint": ["There isn't a GitHub Pages site here", "For root URLs (like http://example.com/) you must provide an index.html"],
        "http_status": [404],
    },
    "Heroku": {
        "cname": ["herokuapp.com", "herokussl.com", "herokudns.com"],
        "fingerprint": ["No such app", "herokucdn.com/error-pages/no-such-app.html"],
        "http_status": [404],
    },
    "Microsoft Azure (Web Apps)": {
        "cname": ["azurewebsites.net", "cloudapp.net", "cloudapp.azure.com"],
        "fingerprint": ["404 Web Site not found", "Error 404 - Web app not found"],
        "http_status": [404],
    },
    "Azure Blob Storage": {
        "cname": ["blob.core.windows.net"],
        "fingerprint": ["The specified blob does not exist", "BlobNotFound"],
        "http_status": [404],
    },
    "Shopify": {
        "cname": ["myshopify.com"],
        "fingerprint": ["Sorry, this shop is currently unavailable"],
        "http_status": [404],
    },
    "Fastly": {
        "cname": ["fastly.net"],
        "fingerprint": ["Fastly error: unknown domain"],
        "http_status": [404, 410],
    },
    "Pantheon": {
        "cname": ["pantheonsite.io"],
        "fingerprint": ["The gods are wise", "404 error unknown site"],
        "http_status": [404],
    },
    "Unbounce": {
        "cname": ["unbouncepages.com"],
        "fingerprint": ["The requested URL was not found on this server"],
        "http_status": [404],
    },
    "Tumblr": {
        "cname": ["domains.tumblr.com"],
        "fingerprint": ["Whatever you were looking for doesn't currently exist at this address"],
        "http_status": [404],
    },
    "WordPress.com": {
        "cname": ["wordpress.com"],
        "fingerprint": ["Do you want to register"],
        "http_status": [404],
    },
    "Surge.sh": {
        "cname": ["surge.sh"],
        "fingerprint": ["project not found"],
        "http_status": [404],
    },
    "Bitbucket": {
        "cname": ["bitbucket.io"],
        "fingerprint": ["Repository not found"],
        "http_status": [404],
    },
    "Statuspage.io": {
        "cname": ["statuspage.io"],
        "fingerprint": ["You are being redirected", "This page could not be found"],
        "http_status": [404],
    },
    "Zendesk": {
        "cname": ["zendesk.com"],
        "fingerprint": ["Help Center Closed"],
        "http_status": [404],
    },
    "UserVoice": {
        "cname": ["uservoice.com"],
        "fingerprint": ["This UserVoice subdomain is currently available"],
        "http_status": [404],
    },
    "Ghost(Pro)": {
        "cname": ["ghost.io"],
        "fingerprint": ["The thing you were looking for is no longer here"],
        "http_status": [404],
    },
    "Helpjuice": {
        "cname": ["helpjuice.com"],
        "fingerprint": ["We could not find what you're looking for"],
        "http_status": [404],
    },
    "Helpscout": {
        "cname": ["helpscoutdocs.com"],
        "fingerprint": ["No settings were found for this company"],
        "http_status": [404],
    },
    "Campaign Monitor": {
        "cname": ["createsend.com", "campaign-archive.com"],
        "fingerprint": ["Trying to access your account"],
        "http_status": [404],
    },
    "Freshdesk": {
        "cname": ["freshdesk.com"],
        "fingerprint": ["There is no helpdesk here"],
        "http_status": [404],
    },
    "ReadMe.io": {
        "cname": ["readme.io"],
        "fingerprint": ["Project doesnt exist... yet!"],
        "http_status": [404],
    },
    "Squarespace": {
        "cname": ["squarespace.com"],
        "fingerprint": ["No Such Account", "Website Expired"],
        "http_status": [404],
    },
    "Strikingly": {
        "cname": ["s.strikinglydns.com"],
        "fingerprint": ["But if you're looking to build your own website"],
        "http_status": [404],
    },
    "Webflow": {
        "cname": ["proxy-ssl.webflow.com", "webflow.io"],
        "fingerprint": ["The page you are looking for doesn't exist or has been moved"],
        "http_status": [404],
    },
    "Kajabi": {
        "cname": ["kajabi.com"],
        "fingerprint": ["The page you were looking for doesn't exist"],
        "http_status": [404],
    },
    "Intercom": {
        "cname": ["custom.intercom.help"],
        "fingerprint": ["This page is reserved for artistic dogs"],
        "http_status": [404],
    },
    "Cargo Collective": {
        "cname": ["cargocollective.com"],
        "fingerprint": ["404 Not Found"],
        "http_status": [404],
    },
    "Netlify": {
        "cname": ["netlify.app", "netlifyglobalcdn.com"],
        "fingerprint": ["Not Found - Request ID"],
        "http_status": [404],
    },
    "Vercel": {
        "cname": ["vercel.app", "now.sh"],
        "fingerprint": ["The deployment could not be found", "DEPLOYMENT_NOT_FOUND"],
        "http_status": [404],
    },
    "Aftership": {
        "cname": ["aftership.com"],
        "fingerprint": ["Oops.</h2><p class=\"text-muted-foreground"],
        "http_status": [404],
    },
    "Feedpress": {
        "cname": ["redirect.feedpress.me"],
        "fingerprint": ["The feed has not been found"],
        "http_status": [404],
    },
    "Simplebooklet": {
        "cname": ["simplebooklet.com"],
        "fingerprint": ["We can't find this Simplebooklet"],
        "http_status": [404],
    },
    "Smartling": {
        "cname": ["smartling.com"],
        "fingerprint": ["Domain is not configured"],
        "http_status": [404],
    },
    "Wishpond": {
        "cname": ["wishpond.com"],
        "fingerprint": ["https://www.wishpond.com/404?campaign=true"],
        "http_status": [404],
    },
    "Pingdom": {
        "cname": ["stats.pingdom.com"],
        "fingerprint": ["Pingdom", "404 - Not Found"],
        "http_status": [404],
    },
}

# A small built-in default wordlist used when the user does not supply one
# with -w. Kept intentionally short for speed; supply a real wordlist for
# proper coverage (e.g. SecLists' subdomains-top1million-*.txt).
DEFAULT_WORDLIST = [
    "www", "mail", "ftp", "webmail", "smtp", "pop", "ns1", "ns2", "cpanel",
    "whm", "autodiscover", "autoconfig", "m", "shop", "blog", "dev", "stage",
    "staging", "test", "api", "app", "admin", "portal", "vpn", "remote",
    "cdn", "static", "assets", "img", "images", "media", "docs", "help",
    "support", "status", "beta", "demo", "sandbox", "git", "gitlab",
    "jenkins", "jira", "confluence", "wiki", "internal", "intranet",
    "secure", "login", "sso", "auth", "billing", "pay", "payments",
    "store", "cart", "checkout", "cms", "old", "legacy", "backup",
    "files", "download", "uploads", "s3", "storage", "db", "mysql",
    "sql", "redis", "cache", "monitor", "grafana", "kibana", "elastic",
    "metrics", "logs", "ci", "cd", "build", "release", "prod",
    "production", "uat", "qa", "preview", "landing", "promo", "campaign",
    "newsletter", "email", "smtp2", "mx", "mx1", "mx2", "ns3", "ns4",
]

CONFIDENCE_ORDER = {"CONFIRMED": 0, "LIKELY": 1, "POSSIBLE": 2, "NONE": 3}


@dataclass
class Result:
    subdomain: str
    resolves: bool = False
    cname: Optional[str] = None
    a_records: list = field(default_factory=list)
    status_code: Optional[int] = None
    scheme: Optional[str] = None
    service: Optional[str] = None
    confidence: str = "NONE"
    evidence: Optional[str] = None
    error: Optional[str] = None

    def to_dict(self):
        return asdict(self)


def load_subdomain_candidates(domain: str, wordlist_path: Optional[str],
                               list_path: Optional[str]) -> list[str]:
    """Build the final list of FQDNs to test."""
    if list_path:
        # Full explicit list of subdomains/hosts already provided by the user
        with open(list_path, "r", encoding="utf-8", errors="ignore") as fh:
            hosts = [line.strip() for line in fh if line.strip() and not line.startswith("#")]
        return hosts

    if wordlist_path:
        with open(wordlist_path, "r", encoding="utf-8", errors="ignore") as fh:
            words = [line.strip() for line in fh if line.strip() and not line.startswith("#")]
    else:
        words = DEFAULT_WORDLIST

    return [f"{w}.{domain}" for w in words]


async def resolve_dns(resolver: "dns.asyncresolver.Resolver", host: str, rtype: str):
    """Resolve a single record type, returning a list of string answers or None."""
    try:
        answer = await resolver.resolve(host, rtype, lifetime=5)
        return [str(r.target if rtype == "CNAME" else r).rstrip(".") for r in answer]
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer,
            dns.resolver.NoNameservers, dns.exception.Timeout):
        return None
    except Exception:
        return None


def match_fingerprint(cname: Optional[str], body: str, status: Optional[int]):
    """Return (service, evidence, confidence) tuple, or None if no match."""
    body_lower = body.lower() if body else ""
    for service, data in FINGERPRINTS.items():
        cname_hit = bool(cname) and any(c in cname.lower() for c in data.get("cname", []))
        for fp in data.get("fingerprint", []):
            if fp.lower() in body_lower:
                return service, fp, "CONFIRMED"
        if cname_hit:
            # CNAME clearly points at a known takeover-prone provider but the
            # body text didn't match a known fingerprint string exactly.
            return service, f"CNAME → {cname}", "LIKELY"
    return None


async def probe_http(session: aiohttp.ClientSession, host: str, timeout: float):
    """Try HTTPS then HTTP, return (status_code, scheme, body) or (None, None, None)."""
    for scheme in ("https", "http"):
        url = f"{scheme}://{host}"
        try:
            async with session.get(
                url,
                timeout=aiohttp.ClientTimeout(total=timeout),
                ssl=False,
                allow_redirects=True,
                headers={"User-Agent": "Mozilla/5.0 (CSF-SubStrike)"},
            ) as resp:
                body = await resp.text(errors="ignore")
                return resp.status, scheme, body
        except Exception:
            continue
    return None, None, None


async def check_host(
    host: str,
    resolver: "dns.asyncresolver.Resolver",
    session: aiohttp.ClientSession,
    semaphore: asyncio.Semaphore,
    timeout: float,
) -> Result:
    async with semaphore:
        result = Result(subdomain=host)

        cname_list = await resolve_dns(resolver, host, "CNAME")
        cname = cname_list[0] if cname_list else None
        result.cname = cname

        a_records = await resolve_dns(resolver, host, "A")
        if a_records:
            result.a_records = a_records
            result.resolves = True
        elif cname:
            result.resolves = True  # CNAME exists even if the A chain is dangling

        # If nothing resolves at all (no CNAME, no A), it's just not a live
        # host — not interesting from a takeover standpoint, skip HTTP probe.
        if not result.resolves and not cname:
            result.confidence = "NONE"
            return result

        status, scheme, body = await probe_http(session, host, timeout)
        result.status_code = status
        result.scheme = scheme

        if body is not None:
            match = match_fingerprint(cname, body, status)
            if match:
                result.service, result.evidence, result.confidence = match
        elif cname:
            # CNAME points somewhere but HTTP failed entirely (connection
            # refused / DNS error on the target) — check if the CNAME target
            # itself is unresolvable (classic dangling-CNAME takeover setup).
            for service, data in FINGERPRINTS.items():
                if any(c in cname.lower() for c in data.get("cname", [])):
                    target_a = await resolve_dns(resolver, cname, "A")
                    if target_a is None:
                        result.service = service
                        result.confidence = "POSSIBLE"
                        result.evidence = f"CNAME → {cname} (target does not resolve / connection failed)"
                    break

        return result


async def run_scan(hosts: list[str], concurrency: int, timeout: float) -> list[Result]:
    resolver = dns.asyncresolver.Resolver()
    resolver.timeout = 5
    resolver.lifetime = 5

    semaphore = asyncio.Semaphore(concurrency)
    connector = aiohttp.TCPConnector(limit=concurrency, ssl=False)

    results: list[Result] = []

    async with aiohttp.ClientSession(connector=connector) as session:
        tasks = [
            asyncio.create_task(check_host(h, resolver, session, semaphore, timeout))
            for h in hosts
        ]

        with Progress(
            TextColumn("[bold cyan]Scanning[/bold cyan]"),
            BarColumn(),
            MofNCompleteColumn(),
            TextColumn("•"),
            TimeElapsedColumn(),
            console=console,
        ) as progress:
            task_id = progress.add_task("scan", total=len(tasks))
            for coro in asyncio.as_completed(tasks):
                res = await coro
                results.append(res)
                progress.advance(task_id)

                if res.confidence in ("CONFIRMED", "LIKELY", "POSSIBLE"):
                    color = {"CONFIRMED": "bold red", "LIKELY": "bold yellow", "POSSIBLE": "yellow"}[res.confidence]
                    console.print(
                        f"  [{color}][{res.confidence}][/{color}] "
                        f"[white]{res.subdomain}[/white] "
                        f"→ [magenta]{res.service}[/magenta] "
                        f"([dim]{res.evidence}[/dim])"
                    )

    return results


def print_summary(results: list[Result], domain: str, elapsed: float):
    vulnerable = [r for r in results if r.confidence != "NONE"]
    vulnerable.sort(key=lambda r: CONFIDENCE_ORDER[r.confidence])
    live = [r for r in results if r.resolves]

    console.print(Rule(style="cyan"))
    console.print(
        Panel(
            f"[bold]Target domain:[/bold] {domain}\n"
            f"[bold]Hosts tested:[/bold] {len(results)}\n"
            f"[bold]Live hosts:[/bold] {len(live)}\n"
            f"[bold]Potential takeovers:[/bold] {len(vulnerable)}\n"
            f"[bold]Elapsed:[/bold] {elapsed:.1f}s",
            title="[bold cyan]CSF-SubStrike Summary[/bold cyan]",
            border_style="cyan",
        )
    )

    if not vulnerable:
        console.print("[green]No subdomain takeover indicators found.[/green]")
        return

    table = Table(title="Potential Subdomain Takeovers", show_lines=False)
    table.add_column("Confidence", style="bold")
    table.add_column("Subdomain", style="white")
    table.add_column("Service", style="magenta")
    table.add_column("CNAME", style="dim")
    table.add_column("Evidence", style="dim", overflow="fold")

    style_map = {"CONFIRMED": "bold red", "LIKELY": "bold yellow", "POSSIBLE": "yellow"}
    for r in vulnerable:
        table.add_row(
            f"[{style_map[r.confidence]}]{r.confidence}[/{style_map[r.confidence]}]",
            r.subdomain,
            r.service or "-",
            r.cname or "-",
            r.evidence or "-",
        )
    console.print(table)


def save_output(results: list[Result], domain: str, path: str):
    payload = {
        "target": domain,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "tool": "CSF-SubStrike",
        "total_tested": len(results),
        "vulnerable_count": len([r for r in results if r.confidence != "NONE"]),
        "results": [r.to_dict() for r in results],
    }
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2)
    console.print(f"[green]✓[/green] Results saved to [bold]{path}[/bold]")


def parse_args():
    parser = argparse.ArgumentParser(
        prog="csf_substrike.py",
        description="CSF-SubStrike — async subdomain enumeration & takeover scanner. "
                    "For authorized security testing only.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("-d", "--domain", required=True, help="Target base domain, e.g. example.com")
    parser.add_argument("-w", "--wordlist", help="Path to a subdomain-prefix wordlist (one word per line)")
    parser.add_argument("-l", "--list", dest="host_list",
                        help="Path to a file of full subdomains to test directly, bypassing -d/-w combination")
    parser.add_argument("-o", "--output", help="Path to write JSON results")
    parser.add_argument("-c", "--concurrency", type=int, default=100,
                        help="Maximum concurrent requests")
    parser.add_argument("-t", "--timeout", type=float, default=8.0,
                        help="Per-request HTTP timeout in seconds")
    parser.add_argument("--confirm-only", action="store_true",
                        help="Only display/save CONFIRMED and LIKELY findings (hide POSSIBLE/noise)")
    parser.add_argument("--quiet", action="store_true",
                        help="Suppress the banner and per-host live alerts, print summary only")
    return parser.parse_args()


async def main():
    args = parse_args()

    if not args.quiet:
        console.print(BANNER)
        console.print(
            "[bold yellow]⚠  For authorized security assessments only. "
            "You are responsible for scope and legal authorization.[/bold yellow]\n"
        )

    hosts = load_subdomain_candidates(args.domain, args.wordlist, args.host_list)
    console.print(f"[cyan]→ Loaded {len(hosts)} candidate host(s) for {args.domain}[/cyan]\n")

    start = time.time()
    results = await run_scan(hosts, args.concurrency, args.timeout)
    elapsed = time.time() - start

    if args.confirm_only:
        results_for_output = [r for r in results if r.confidence in ("CONFIRMED", "LIKELY")]
    else:
        results_for_output = results

    print_summary(results, args.domain, elapsed)

    if args.output:
        save_output(results_for_output, args.domain, args.output)


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        console.print("\n[red]Interrupted by user.[/red]")
        sys.exit(130)
