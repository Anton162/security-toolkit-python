#!/usr/bin/env python3
"""
Web Directory Scanner — brute-force hidden paths on a web server.
Looks for unprotected admin panels, config files, backups, and API endpoints.
"""

import argparse
import urllib.request
import urllib.error
import concurrent.futures
import ssl
import time
from datetime import datetime

BUILTIN_PATHS = [
    # Admin panels
    "admin", "administrator", "admin.php", "admin/login", "wp-admin",
    "phpmyadmin", "pma", "adminer", "panel", "dashboard", "cpanel",
    # Configs & backups
    ".env", ".env.bak", ".env.local", "config.php", "config.yml",
    "config.json", "settings.php", "database.yml", "db.php",
    "backup.zip", "backup.tar.gz", "backup.sql", "dump.sql",
    "site.zip", "www.zip", "htdocs.zip",
    # VCS
    ".git/HEAD", ".git/config", ".svn/entries", ".htaccess",
    ".htpasswd", ".DS_Store",
    # Logs & debug
    "logs", "log", "error.log", "access.log", "debug.log",
    "phpinfo.php", "info.php", "test.php", "shell.php",
    # API & services
    "api", "api/v1", "api/v2", "swagger", "swagger-ui.html",
    "api-docs", "openapi.json", "graphql", "graphiql",
    # CMS paths
    "wp-config.php", "wp-login.php", "wp-json",
    "joomla", "administrator/index.php",
    "drupal", "sites/default/settings.php",
    # Monitoring
    "server-status", "server-info", "status", "health",
    "metrics", "actuator", "actuator/env", "actuator/beans",
    # Well-known
    "robots.txt", "sitemap.xml", "crossdomain.xml",
    "security.txt", ".well-known/security.txt",
    # Stale files
    "old", "bak", "backup", "temp", "tmp", "test", "dev", "staging",
]

INTERESTING_CODES = {200, 201, 204, 301, 302, 307, 401, 403, 500}


def probe(base_url: str, path: str, timeout: int, verify_ssl: bool) -> dict | None:
    url = f"{base_url.rstrip('/')}/{path}"
    ctx = ssl.create_default_context() if verify_ssl else ssl._create_unverified_context()
    req = urllib.request.Request(
        url, method="HEAD",
        headers={"User-Agent": "Mozilla/5.0 (compatible; SecurityScanner/1.0)"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            return {
                "url": url, "path": path, "status": resp.status,
                "length": resp.headers.get("Content-Length", "?"),
                "type": resp.headers.get("Content-Type", "").split(";")[0].strip(),
            }
    except urllib.error.HTTPError as e:
        if e.code in INTERESTING_CODES:
            return {"url": url, "path": path, "status": e.code, "length": "?", "type": ""}
    except Exception:
        pass
    return None


STATUS_LABELS = {
    200: "\033[92m200 OK\033[0m",        301: "\033[94m301 Redirect\033[0m",
    302: "\033[94m302 Redirect\033[0m",  307: "\033[94m307 Redirect\033[0m",
    401: "\033[93m401 Unauth\033[0m",    403: "\033[93m403 Forbidden\033[0m",
    500: "\033[91m500 Error\033[0m",
}


def scan(base_url, paths, threads=20, timeout=8, verify_ssl=True, delay=0.0):
    print(f"\n{'='*60}")
    print(f"  Target  : {base_url}")
    print(f"  Paths   : {len(paths)}")
    print(f"  Threads : {threads}")
    print(f"  Started : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"{'='*60}\n")

    found = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as executor:
        futures = {executor.submit(probe, base_url, p, timeout, verify_ssl): p for p in paths}
        for future in concurrent.futures.as_completed(futures):
            result = future.result()
            if result:
                found.append(result)
                label = STATUS_LABELS.get(result["status"], str(result["status"]))
                type_str = f"  [{result['type']}]" if result["type"] else ""
                size_str = f"  ({result['length']} bytes)" if result["length"] != "?" else ""
                print(f"  {label}  /{result['path']}{type_str}{size_str}")
            if delay:
                time.sleep(delay)

    accessible = [r for r in found if r["status"] == 200]
    protected  = [r for r in found if r["status"] in (401, 403)]

    print(f"\n{'='*60}")
    print(f"  Total found    : {len(found)}")
    print(f"  Accessible     : {len(accessible)}")
    print(f"  Protected      : {len(protected)}")
    print(f"  Finished       : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"{'='*60}\n")
    return found


def load_paths(path: str) -> list[str]:
    with open(path, encoding="utf-8", errors="ignore") as f:
        return [ln.strip().lstrip("/") for ln in f if ln.strip() and not ln.startswith("#")]


def main():
    parser = argparse.ArgumentParser(
        description="Web Directory Scanner — discover hidden paths",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python dir_scanner.py -u https://example.com
  python dir_scanner.py -u https://example.com -w wordlist.txt
  python dir_scanner.py -u https://example.com --threads 30 --delay 0.1
  python dir_scanner.py -u https://example.com --no-verify
        """,
    )
    parser.add_argument("-u", "--url", required=True, help="Base URL of the target")
    parser.add_argument("-w", "--wordlist", help="Path to a wordlist file")
    parser.add_argument("--threads", type=int, default=20, help="Thread count (default: 20)")
    parser.add_argument("--timeout", type=int, default=8, help="Request timeout in seconds")
    parser.add_argument("--delay", type=float, default=0.0, help="Delay between requests (seconds)")
    parser.add_argument("--no-verify", action="store_true", help="Skip SSL verification")

    args = parser.parse_args()
    if not args.url.startswith(("http://", "https://")):
        args.url = "https://" + args.url

    if args.wordlist:
        paths = load_paths(args.wordlist)
    else:
        print("  [*] Using built-in critical path list")
        paths = BUILTIN_PATHS

    scan(args.url, paths, threads=args.threads, timeout=args.timeout,
         verify_ssl=not args.no_verify, delay=args.delay)


if __name__ == "__main__":
    main()
