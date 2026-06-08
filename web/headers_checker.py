#!/usr/bin/env python3
"""
HTTP Security Headers Checker — analyse a web server's security-related response headers.
Checks for presence and configuration of important HTTP protection headers.
"""

import argparse
import urllib.request
import urllib.error
import ssl
import json
from dataclasses import dataclass, field


@dataclass
class HeaderCheck:
    name: str
    present: bool
    value: str = ""
    risk: str = "INFO"      # INFO | LOW | MEDIUM | HIGH | CRITICAL
    note: str = ""


SECURITY_HEADERS = {
    "Strict-Transport-Security": {
        "risk_absent": "HIGH",
        "tip": "Add: max-age=31536000; includeSubDomains; preload",
    },
    "Content-Security-Policy": {
        "risk_absent": "HIGH",
        "tip": "Define allowed content sources (script-src, style-src, etc.)",
    },
    "X-Content-Type-Options": {
        "risk_absent": "MEDIUM",
        "tip": "Add: nosniff",
    },
    "X-Frame-Options": {
        "risk_absent": "MEDIUM",
        "tip": "Add: DENY or SAMEORIGIN",
    },
    "X-XSS-Protection": {
        "risk_absent": "LOW",
        "tip": "Add: 1; mode=block (legacy but still useful)",
    },
    "Referrer-Policy": {
        "risk_absent": "LOW",
        "tip": "Add: strict-origin-when-cross-origin",
    },
    "Permissions-Policy": {
        "risk_absent": "LOW",
        "tip": "Restrict browser API access (camera, microphone, geolocation, etc.)",
    },
    "Cache-Control": {
        "risk_absent": "INFO",
        "tip": "For private pages: no-store, no-cache",
    },
}

LEAK_HEADERS = ["Server", "X-Powered-By", "X-AspNet-Version", "X-Generator"]


def check_url(url: str, timeout: int = 10, verify_ssl: bool = True) -> tuple:
    """Fetch the URL and return its response headers."""
    ctx = ssl.create_default_context() if verify_ssl else ssl._create_unverified_context()
    req = urllib.request.Request(url, headers={"User-Agent": "SecurityHeadersChecker/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            return {k.lower(): v for k, v in resp.headers.items()}, resp.status, resp.url
    except urllib.error.HTTPError as e:
        return {k.lower(): v for k, v in e.headers.items()}, e.code, url
    except ssl.SSLError as e:
        raise RuntimeError(f"SSL error: {e}. Try --no-verify")


def analyze_headers(raw_headers: dict) -> list[HeaderCheck]:
    results = []

    for header, meta in SECURITY_HEADERS.items():
        key = header.lower()
        present = key in raw_headers
        value = raw_headers.get(key, "")
        results.append(HeaderCheck(
            name=header, present=present, value=value,
            risk="INFO" if present else meta["risk_absent"],
            note=meta["tip"] if not present else "",
        ))

    for header in LEAK_HEADERS:
        key = header.lower()
        if key in raw_headers:
            results.append(HeaderCheck(
                name=header, present=True, value=raw_headers[key],
                risk="MEDIUM",
                note="Header leaks technology stack information — consider hiding it",
            ))

    return results


RISK_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
RISK_COLORS = {
    "CRITICAL": "\033[91m", "HIGH": "\033[91m",
    "MEDIUM": "\033[93m", "LOW": "\033[94m", "INFO": "\033[92m",
}
RESET = "\033[0m"


def print_report(url: str, status: int, final_url: str, results: list[HeaderCheck], json_out: bool):
    if json_out:
        data = {
            "url": url, "status": status, "final_url": final_url,
            "checks": [{"header": r.name, "present": r.present, "value": r.value,
                        "risk": r.risk, "note": r.note} for r in results],
        }
        print(json.dumps(data, indent=2))
        return

    print(f"\n{'='*60}")
    print(f"  URL    : {url}")
    if final_url != url:
        print(f"  Redirect → {final_url}")
    print(f"  Status : {status}")
    print(f"{'='*60}\n")

    for r in sorted(results, key=lambda r: RISK_ORDER.get(r.risk, 9)):
        color = RISK_COLORS.get(r.risk, "")
        icon = "✓" if r.present else "✗"
        val_str = f"  → {r.value[:70]}" if r.value else ""
        print(f"  {icon} {r.name:<35} {color}[{r.risk}]{RESET}{val_str}")
        if r.note:
            print(f"      💡 {r.note}")

    issues = [r for r in results if r.risk in ("CRITICAL", "HIGH", "MEDIUM")]
    score = max(0, 100 - len([r for r in results if not r.present and r.risk != "INFO"]) * 15)
    print(f"\n{'='*60}")
    print(f"  Issues (HIGH/MEDIUM) : {len(issues)}")
    print(f"  Security score       : {score}/100")
    print(f"{'='*60}\n")


def main():
    parser = argparse.ArgumentParser(
        description="HTTP Security Headers Checker",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python headers_checker.py -u https://example.com
  python headers_checker.py -u https://example.com --json
  python headers_checker.py -u https://self-signed.example.com --no-verify
        """,
    )
    parser.add_argument("-u", "--url", required=True, help="Target URL (https://...)")
    parser.add_argument("--json", action="store_true", help="Output in JSON format")
    parser.add_argument("--no-verify", action="store_true", help="Skip SSL certificate verification")
    parser.add_argument("--timeout", type=int, default=10, help="Request timeout in seconds")

    args = parser.parse_args()

    if not args.url.startswith(("http://", "https://")):
        args.url = "https://" + args.url

    try:
        raw_headers, status, final_url = check_url(args.url, args.timeout, not args.no_verify)
        results = analyze_headers(raw_headers)
        print_report(args.url, status, final_url, results, json_out=args.json)
    except RuntimeError as e:
        print(f"[!] {e}")
    except Exception as e:
        print(f"[!] Connection error: {e}")


if __name__ == "__main__":
    main()
