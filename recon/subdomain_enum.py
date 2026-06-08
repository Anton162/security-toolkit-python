#!/usr/bin/env python3
"""
Subdomain Enumerator — discover active subdomains via DNS resolution and wordlist brute-force.
"""

import argparse
import socket
import concurrent.futures
import os
from datetime import datetime

BUILTIN_WORDLIST = [
    "www", "mail", "ftp", "smtp", "pop", "imap", "webmail", "admin",
    "portal", "api", "app", "dev", "staging", "test", "beta", "demo",
    "vpn", "remote", "ssh", "git", "gitlab", "github", "jenkins",
    "jira", "confluence", "wiki", "docs", "help", "support", "status",
    "monitor", "metrics", "grafana", "kibana", "elastic", "db", "mysql",
    "postgres", "redis", "cache", "cdn", "static", "assets", "img",
    "media", "upload", "download", "shop", "store", "payment", "billing",
    "dashboard", "panel", "cpanel", "whm", "plesk", "ns1", "ns2",
    "mx", "mx1", "mx2", "cloud", "s3", "backup", "archive", "old",
    "new", "v2", "api2", "mobile", "m", "secure", "ssl",
    "login", "auth", "sso", "id", "account", "accounts",
    "internal", "intranet", "corp", "private", "office",
]


def resolve_subdomain(subdomain: str, domain: str, timeout: float = 2.0) -> dict | None:
    """Attempt to resolve a subdomain. Returns a result dict or None."""
    fqdn = f"{subdomain}.{domain}"
    socket.setdefaulttimeout(timeout)
    try:
        ips = socket.gethostbyname_ex(fqdn)[2]
        return {"subdomain": fqdn, "ips": ips}
    except (socket.gaierror, socket.timeout):
        return None


def enumerate_subdomains(domain: str, wordlist: list[str],
                         threads: int = 50, timeout: float = 2.0) -> list[dict]:
    print(f"\n{'='*55}")
    print(f"  Domain   : {domain}")
    print(f"  Wordlist : {len(wordlist)} words")
    print(f"  Threads  : {threads}")
    print(f"  Started  : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"{'='*55}\n")

    found = []
    scanned = 0

    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as executor:
        futures = {executor.submit(resolve_subdomain, sub, domain, timeout): sub for sub in wordlist}
        for future in concurrent.futures.as_completed(futures):
            scanned += 1
            result = future.result()
            if result:
                found.append(result)
                print(f"  [FOUND] {result['subdomain']:<40} → {', '.join(result['ips'])}")
            if scanned % 100 == 0:
                print(f"  ... checked {scanned}/{len(wordlist)} ({scanned/len(wordlist)*100:.0f}%)", end="\r")

    print(f"\n{'='*55}")
    print(f"  Subdomains found : {len(found)}")
    print(f"  Finished         : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"{'='*55}\n")
    return found


def load_wordlist(path: str) -> list[str]:
    if not os.path.isfile(path):
        print(f"[!] File not found: {path}")
        return []
    with open(path, encoding="utf-8", errors="ignore") as f:
        return [line.strip() for line in f if line.strip() and not line.startswith("#")]


def save_results(found: list[dict], output: str):
    with open(output, "w", encoding="utf-8") as f:
        f.write(f"# Subdomain Enumeration Results\n")
        f.write(f"# {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n")
        for entry in found:
            f.write(f"{entry['subdomain']}\t{', '.join(entry['ips'])}\n")
    print(f"  [+] Results saved to: {output}")


def main():
    parser = argparse.ArgumentParser(
        description="Subdomain Enumerator — DNS brute-force",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python subdomain_enum.py -d example.com
  python subdomain_enum.py -d example.com -w /usr/share/wordlists/subdomains.txt
  python subdomain_enum.py -d example.com --threads 100 -o results.txt
        """,
    )
    parser.add_argument("-d", "--domain", required=True, help="Target domain (example.com)")
    parser.add_argument("-w", "--wordlist", help="Path to wordlist file (one subdomain per line)")
    parser.add_argument("--threads", type=int, default=50, help="Thread count (default: 50)")
    parser.add_argument("--timeout", type=float, default=2.0, help="DNS timeout in seconds")
    parser.add_argument("-o", "--output", help="File to save results")

    args = parser.parse_args()

    if args.wordlist:
        wordlist = load_wordlist(args.wordlist) or BUILTIN_WORDLIST
    else:
        print("  [*] Using built-in wordlist")
        wordlist = BUILTIN_WORDLIST

    found = enumerate_subdomains(args.domain, wordlist, args.threads, args.timeout)

    if args.output and found:
        save_results(found, args.output)


if __name__ == "__main__":
    main()
