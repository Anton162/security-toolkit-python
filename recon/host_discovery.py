#!/usr/bin/env python3
"""
Network Host Discovery — find active hosts in a subnet using ICMP ping and TCP fallback.
"""

import argparse
import socket
import subprocess
import concurrent.futures
import ipaddress
import platform
from datetime import datetime


def ping_host(ip: str, count: int = 1, timeout: int = 1) -> bool:
    """Send an ICMP ping. Works on Windows and Linux/macOS."""
    system = platform.system()
    cmd = (["ping", "-n", str(count), "-w", str(timeout * 1000), ip]
           if system == "Windows"
           else ["ping", "-c", str(count), "-W", str(timeout), ip])
    try:
        return subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0
    except Exception:
        return False


def tcp_check(ip: str, port: int = 80, timeout: float = 1.0) -> bool:
    """Check host reachability via TCP connect."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            return s.connect_ex((ip, port)) == 0
    except Exception:
        return False


def resolve_hostname(ip: str) -> str:
    try:
        return socket.gethostbyaddr(ip)[0]
    except (socket.herror, socket.gaierror):
        return ""


def probe_host(ip: str, tcp_ports: list[int], timeout: float) -> dict | None:
    alive_by_ping = ping_host(ip, timeout=int(timeout))
    alive_by_tcp, open_port = False, None

    if not alive_by_ping:
        for port in tcp_ports:
            if tcp_check(ip, port, timeout):
                alive_by_tcp, open_port = True, port
                break

    if alive_by_ping or alive_by_tcp:
        return {
            "ip": ip,
            "hostname": resolve_hostname(ip),
            "method": "ping" if alive_by_ping else f"tcp/{open_port}",
        }
    return None


def parse_network(network_str: str) -> list[str]:
    try:
        net = ipaddress.ip_network(network_str, strict=False)
        hosts = list(net.hosts())
        return [str(ip) for ip in hosts] if hosts else [str(net.network_address)]
    except ValueError:
        if "-" in network_str:
            parts = network_str.split("-")
            base = ".".join(parts[0].split(".")[:3])
            start = int(parts[0].split(".")[-1])
            end = int(parts[1]) if "." not in parts[1] else int(parts[1].split(".")[-1])
            return [f"{base}.{i}" for i in range(start, end + 1)]
        return [network_str]


def discover(targets, threads=50, timeout=1.0, tcp_ports=None):
    if tcp_ports is None:
        tcp_ports = [80, 443, 22, 445]

    print(f"\n{'='*55}")
    print(f"  Hosts to check : {len(targets)}")
    print(f"  Threads        : {threads}")
    print(f"  TCP fallback   : {tcp_ports}")
    print(f"  Started        : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"{'='*55}\n")

    alive = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as executor:
        futures = {executor.submit(probe_host, ip, tcp_ports, timeout): ip for ip in targets}
        for future in concurrent.futures.as_completed(futures):
            result = future.result()
            if result:
                alive.append(result)
                host_str = f"({result['hostname']})" if result["hostname"] else ""
                print(f"  [UP]  {result['ip']:<18} {host_str:<35} via {result['method']}")

    print(f"\n{'='*55}")
    print(f"  Live hosts : {len(alive)}")
    print(f"  Finished   : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"{'='*55}\n")
    return alive


def main():
    parser = argparse.ArgumentParser(
        description="Network Host Discovery",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python host_discovery.py -n 192.168.1.0/24
  python host_discovery.py -n 10.0.0.1-50
  python host_discovery.py -n 192.168.1.0/24 --tcp-ports 22,80,443,8080
  python host_discovery.py -n 172.16.0.0/16 --threads 100

Note: ICMP ping may require root/administrator privileges.
      Without them the tool automatically falls back to TCP probing.
        """,
    )
    parser.add_argument("-n", "--network", required=True,
                        help="Network: 192.168.1.0/24, 10.0.0.1-50, or single IP")
    parser.add_argument("--threads", type=int, default=50)
    parser.add_argument("--timeout", type=float, default=1.0)
    parser.add_argument("--tcp-ports", default="80,443,22,445")
    parser.add_argument("-o", "--output")

    args = parser.parse_args()
    tcp_ports = [int(p.strip()) for p in args.tcp_ports.split(",")]
    targets = parse_network(args.network)

    if len(targets) > 65536:
        print(f"[!] Range too large: {len(targets)} addresses. Use /16 or smaller.")
        return

    alive = discover(targets, threads=args.threads, timeout=args.timeout, tcp_ports=tcp_ports)

    if args.output and alive:
        with open(args.output, "w") as f:
            for h in alive:
                f.write(f"{h['ip']}\t{h['hostname']}\t{h['method']}\n")
        print(f"  [+] Results saved to: {args.output}")


if __name__ == "__main__":
    main()
