#!/usr/bin/env python3
"""
SSL/TLS Certificate Analyzer — inspect a server's SSL certificate and TLS configuration.
Checks expiry, protocol version, cipher strength, and Subject Alternative Names.
"""

import argparse
import ssl
import socket
import json
from datetime import datetime, timezone

WEAK_PROTOCOLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}
WEAK_CIPHERS_KEYWORDS = ["RC4", "DES", "EXPORT", "NULL", "ANON", "MD5"]


def get_certificate(host: str, port: int = 443, timeout: int = 10) -> dict:
    """Connect to the host and retrieve certificate and TLS handshake info."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            return {
                "cert": ssock.getpeercert(),
                "cipher": ssock.cipher(),
                "tls_version": ssock.version(),
            }


def analyze_certificate(info: dict, host: str) -> list[dict]:
    findings = []
    cert = info["cert"]
    cipher_name, _, cipher_bits = info["cipher"]
    tls_version = info["tls_version"]
    now = datetime.now(timezone.utc)

    def parse_cert_date(s):
        return datetime.strptime(s, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)

    not_after_str = cert.get("notAfter", "")
    not_before_str = cert.get("notBefore", "")

    if not_after_str:
        not_after = parse_cert_date(not_after_str)
        days_left = (not_after - now).days
        if days_left < 0:
            findings.append({"risk": "CRITICAL", "msg": f"Certificate EXPIRED {abs(days_left)} days ago"})
        elif days_left < 14:
            findings.append({"risk": "CRITICAL", "msg": f"Certificate expires in {days_left} days!"})
        elif days_left < 30:
            findings.append({"risk": "HIGH",     "msg": f"Certificate expires in {days_left} days"})
        elif days_left < 90:
            findings.append({"risk": "MEDIUM",   "msg": f"Certificate expires in {days_left} days"})
        else:
            findings.append({"risk": "INFO",     "msg": f"Certificate valid for {days_left} more days"})

    if tls_version in WEAK_PROTOCOLS:
        findings.append({"risk": "HIGH", "msg": f"Weak protocol: {tls_version} (insecure)"})
    else:
        findings.append({"risk": "INFO", "msg": f"Protocol: {tls_version}"})

    if any(kw in cipher_name.upper() for kw in WEAK_CIPHERS_KEYWORDS):
        findings.append({"risk": "HIGH", "msg": f"Weak cipher: {cipher_name}"})
    elif cipher_bits and cipher_bits < 128:
        findings.append({"risk": "MEDIUM", "msg": f"Short key length: {cipher_bits} bits"})
    else:
        findings.append({"risk": "INFO", "msg": f"Cipher: {cipher_name} ({cipher_bits} bits)"})

    san = cert.get("subjectAltName", [])
    san_list = [v for t, v in san if t == "DNS"]
    if not san_list:
        findings.append({"risk": "MEDIUM", "msg": "No Subject Alternative Names (SAN)"})
    elif host not in san_list and f"*.{'.'.join(host.split('.')[1:])}" not in san_list:
        findings.append({"risk": "HIGH", "msg": f"Host '{host}' not found in SAN: {san_list}"})
    else:
        findings.append({"risk": "INFO", "msg": f"SAN: {', '.join(san_list[:5])}"})

    subject = dict(x[0] for x in cert.get("subject", []))
    issuer  = dict(x[0] for x in cert.get("issuer", []))
    findings.append({"risk": "INFO", "msg": f"Issued by: {issuer.get('organizationName', issuer.get('commonName', 'N/A'))}"})
    findings.append({"risk": "INFO", "msg": f"Subject: {subject.get('commonName', 'N/A')}"})
    if not_before_str:
        findings.append({"risk": "INFO", "msg": f"Valid from: {not_before_str}"})
    if not_after_str:
        findings.append({"risk": "INFO", "msg": f"Valid until: {not_after_str}"})

    return findings


RISK_ORDER  = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
RISK_COLORS = {"CRITICAL": "\033[91m", "HIGH": "\033[91m",
               "MEDIUM": "\033[93m", "LOW": "\033[94m", "INFO": "\033[92m"}
RESET = "\033[0m"


def print_report(host: str, port: int, findings: list[dict], json_out: bool):
    if json_out:
        print(json.dumps({"host": host, "port": port, "findings": findings}, indent=2))
        return

    print(f"\n{'='*55}")
    print(f"  Host     : {host}:{port}")
    print(f"  Analysed : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"{'='*55}\n")

    for f in sorted(findings, key=lambda x: RISK_ORDER.get(x["risk"], 9)):
        color = RISK_COLORS.get(f["risk"], "")
        icon = "✗" if f["risk"] in ("CRITICAL", "HIGH", "MEDIUM") else "✓"
        print(f"  {icon} {color}[{f['risk']:<8}]{RESET} {f['msg']}")

    critical = sum(1 for f in findings if f["risk"] in ("CRITICAL", "HIGH"))
    print(f"\n{'='*55}")
    print(f"  Critical issues: {critical}")
    print(f"{'='*55}\n")


def main():
    parser = argparse.ArgumentParser(
        description="SSL/TLS Certificate Analyzer",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python ssl_checker.py -H example.com
  python ssl_checker.py -H mail.example.com -p 465
  python ssl_checker.py -H example.com --json
        """,
    )
    parser.add_argument("-H", "--host", required=True, help="Target hostname")
    parser.add_argument("-p", "--port", type=int, default=443, help="Port (default: 443)")
    parser.add_argument("--json", action="store_true", help="Output in JSON format")
    parser.add_argument("--timeout", type=int, default=10, help="Timeout in seconds")

    args = parser.parse_args()

    try:
        info = get_certificate(args.host, args.port, args.timeout)
        findings = analyze_certificate(info, args.host)
        print_report(args.host, args.port, findings, json_out=args.json)
    except ssl.SSLCertVerificationError as e:
        print(f"[!] SSL verification error: {e}")
    except ConnectionRefusedError:
        print(f"[!] Connection refused: {args.host}:{args.port}")
    except Exception as e:
        print(f"[!] Error: {e}")


if __name__ == "__main__":
    main()
