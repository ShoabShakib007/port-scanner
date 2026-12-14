#!/usr/bin/env python3
"""
Simple multithreaded TCP port scanner.

Only scan machines you own or have written permission to test.
Scanning other people's systems without permission can be illegal
(in Australia, see the Criminal Code Act 1995, Part 10.7).

Usage examples:
    python port_scanner.py 127.0.0.1
    python port_scanner.py 192.168.1.1 -p 1-1024
    python port_scanner.py 192.168.1.1 -p 22,80,443 --banner
"""

import argparse
import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

# A few well-known ports and what usually runs on them.
COMMON_SERVICES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 135: "MS RPC", 139: "NetBIOS",
    143: "IMAP", 443: "HTTPS", 445: "SMB", 993: "IMAPS",
    995: "POP3S", 1433: "MS SQL", 3306: "MySQL", 3389: "RDP",
    5432: "PostgreSQL", 5900: "VNC", 6379: "Redis",
    8080: "HTTP-alt", 8443: "HTTPS-alt",
}


def parse_ports(spec: str) -> list[int]:
    """Turn '22,80,1000-1010' into a sorted list of port numbers."""
    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        try:
            if "-" in part:
                start, end = (int(x) for x in part.split("-", 1))
                if start > end:
                    start, end = end, start
                ports.update(range(start, end + 1))
            else:
                ports.add(int(part))
        except ValueError:
            raise ValueError(f"Invalid port value: '{part}' "
                             "(use numbers like 22,80 or 1-1024)") from None
    bad = [p for p in ports if not 1 <= p <= 65535]
    if bad:
        raise ValueError(f"Ports must be between 1 and 65535 (got {bad[0]})")
    return sorted(ports)


def grab_banner(sock: socket.socket) -> str:
    """Try to read the first line a service sends (e.g. SSH version)."""
    try:
        sock.settimeout(1.0)
        data = sock.recv(1024)
        return data.decode(errors="replace").strip().splitlines()[0][:80]
    except (socket.timeout, OSError, IndexError):
        return ""


def scan_port(host: str, port: int, timeout: float, banner: bool):
    """
    Try a full TCP connect (the 'three-way handshake').
    If connect_ex returns 0, something is listening -> port is OPEN.

    Returns (port, status, info) where status is "open", "closed" or "error".
    Errors (e.g. "Too many open files") are reported, not silently ignored,
    so a failed check is never mistaken for a closed port.
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            if sock.connect_ex((host, port)) == 0:
                info = grab_banner(sock) if banner else ""
                return port, "open", info
        return port, "closed", ""
    except OSError as e:
        return port, "error", str(e)


def positive_int(value: str) -> int:
    n = int(value)
    if n < 1:
        raise argparse.ArgumentTypeError("must be 1 or more")
    return n


def positive_float(value: str) -> float:
    n = float(value)
    if n <= 0:
        raise argparse.ArgumentTypeError("must be greater than 0")
    return n


def main() -> int:
    parser = argparse.ArgumentParser(description="Simple TCP port scanner")
    parser.add_argument("host", help="Target IP or hostname (one you own!)")
    parser.add_argument("-p", "--ports", default="1-1024",
                        help="Ports, e.g. 22,80,443 or 1-1024 (default 1-1024)")
    parser.add_argument("-t", "--threads", type=positive_int, default=100,
                        help="Number of threads (default 100)")
    parser.add_argument("--timeout", type=positive_float, default=0.5,
                        help="Seconds to wait per port (default 0.5)")
    parser.add_argument("--banner", action="store_true",
                        help="Try to grab service banners from open ports")
    args = parser.parse_args()

    try:
        ip = socket.gethostbyname(args.host)
        ports = parse_ports(args.ports)
    except socket.gaierror:
        print(f"[!] Could not resolve host: {args.host}")
        return 1
    except ValueError as e:
        print(f"[!] {e}")
        return 1

    print(f"[*] Scanning {args.host} ({ip}) - {len(ports)} ports")
    start = time.time()
    open_ports = []
    errors = []

    pool = ThreadPoolExecutor(max_workers=args.threads)
    try:
        futures = [pool.submit(scan_port, ip, p, args.timeout, args.banner)
                   for p in ports]
        for fut in as_completed(futures):
            port, status, info = fut.result()
            if status == "open":
                open_ports.append((port, info))
            elif status == "error":
                errors.append((port, info))
    except KeyboardInterrupt:
        # Drop every port still waiting in the queue so we exit quickly
        # instead of finishing the whole scan first.
        pool.shutdown(wait=False, cancel_futures=True)
        raise
    pool.shutdown()

    open_ports.sort()
    if open_ports:
        print(f"\n{'PORT':<8}{'SERVICE':<14}BANNER")
        for port, info in open_ports:
            service = COMMON_SERVICES.get(port, "unknown")
            print(f"{port:<8}{service:<14}{info}")
    else:
        print("\n[-] No open ports found.")

    if errors:
        print(f"\n[!] {len(errors)} port(s) could not be checked "
              f"(first error: {errors[0][1]}). Try fewer threads (-t).")

    print(f"\n[*] Done in {time.time() - start:.2f}s - "
          f"{len(open_ports)} open port(s)")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\n[!] Scan cancelled.")
        sys.exit(130)
