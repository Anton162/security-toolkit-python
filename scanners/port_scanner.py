#!/usr/bin/env python3
"""
Port Scanner — fast multi-threaded TCP port scanner with service detection and banner grabbing.
"""

import socket
import argparse
import concurrent.futures
from datetime import datetime

COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 135: "MS RPC", 139: "NetBIOS",
    143: "IMAP", 443: "HTTPS", 445: "SMB", 993: "IMAPS",
    995: "POP3S", 1723: "PPTP", 3306: "MySQL", 3389: "RDP",
    5432: "PostgreSQL", 5900: "VNC", 6379: "Redis",
    8080: "HTTP-Alt", 8443: "HTTPS-Alt", 27017: "MongoDB",
}


def scan_port(host: str, port: int, timeout: float = 1.0) -> dict | None:
    """Probe a single port. Returns a result dict or None if closed."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            if s.connect_ex((host, port)) == 0:
                service = COMMON_PORTS.get(port, "Unknown")
                banner = ""
                try:
                    s.send(b"HEAD / HTTP/1.0\r\n\r\n")
                    banner = s.recv(256).decode("utf-8", errors="ignore").strip()
                except Exception:
                    pass
                return {"port": port, "service": service, "banner": banner}
    except (socket.gaierror, OSError):
        pass
    return None


def scan_host(host: str, ports: list[int], threads: int = 100, timeout: float = 1.0):
    """Scan a host across a list of ports using a thread pool."""
    print(f"\n{'='*55}")
    print(f"  Target  : {host}")
    print(f"  Started : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"  Ports   : {len(ports)}")
    print(f"{'='*55}\n")

    open_ports = []

    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as executor:
        futures = {executor.submit(scan_port, host, p, timeout): p for p in ports}
        for future in concurrent.futures.as_completed(futures):
            result = future.result()
            if result:
                open_ports.append(result)
                banner_info = f"  ↳ {result['banner'][:60]}" if result["banner"] else ""
                print(f"  [OPEN] {result['port']:<6} {result['service']:<15}{banner_info}")

    print(f"\n{'='*55}")
    print(f"  Open ports : {len(open_ports)}")
    print(f"  Finished   : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"{'='*55}\n")

    return open_ports


def parse_ports(port_str: str) -> list[int]:
    """Parse a port expression like '22,80,100-200'."""
    ports = []
    for part in port_str.split(","):
        part = part.strip()
        if "-" in part:
            start, end = part.split("-")
            ports.extend(range(int(start), int(end) + 1))
        else:
            ports.append(int(part))
    return sorted(set(ports))


def main():
    parser = argparse.ArgumentParser(
        description="Port Scanner — multi-threaded TCP port scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python port_scanner.py -t 192.168.1.1
  python port_scanner.py -t example.com -p 22,80,443,8080
  python port_scanner.py -t 10.0.0.1 -p 1-1024 --threads 200
  python port_scanner.py -t 192.168.1.1 --common
        """,
    )
    parser.add_argument("-t", "--target", required=True, help="Target IP address or hostname")
    parser.add_argument("-p", "--ports", default="1-1024",
                        help="Ports: '80', '22,443', '1-65535' (default: 1-1024)")
    parser.add_argument("--common", action="store_true", help="Scan common ports only")
    parser.add_argument("--threads", type=int, default=100, help="Thread count (default: 100)")
    parser.add_argument("--timeout", type=float, default=1.0, help="Connection timeout in seconds (default: 1.0)")

    args = parser.parse_args()

    try:
        target_ip = socket.gethostbyname(args.target)
        if target_ip != args.target:
            print(f"  Resolved: {args.target} → {target_ip}")
    except socket.gaierror:
        print(f"[!] Could not resolve host: {args.target}")
        return

    ports = list(COMMON_PORTS.keys()) if args.common else parse_ports(args.ports)
    scan_host(target_ip, ports, threads=args.threads, timeout=args.timeout)


if __name__ == "__main__":
    main()
