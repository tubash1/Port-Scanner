#!/usr/bin/env python3
import socket
import argparse
import sys
import threading
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed

COMMON_SERVICES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 111: "RPCBind", 135: "MSRPC",
    139: "NetBIOS", 143: "IMAP", 443: "HTTPS", 445: "SMB",
    993: "IMAPS", 995: "POP3S", 1433: "MSSQL", 1521: "Oracle",
    3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC",
    6379: "Redis", 8080: "HTTP-Proxy", 8443: "HTTPS-Alt",
    27017: "MongoDB",
}


def resolve_target(target: str) -> str:
    try:
        ip = socket.gethostbyname(target)
        return ip
    except socket.gaierror:
        print(f"[!] Error: Could not resolve hostname '{target}'")
        sys.exit(1)


def grab_banner(ip: str, port: int, timeout: float = 2.0) -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect((ip, port))
            s.sendall(b"HEAD / HTTP/1.1\r\nHost: target\r\n\r\n")
            banner = s.recv(1024).decode("utf-8", errors="ignore").strip()
            return banner[:100] if banner else ""
    except Exception:
        return ""


def scan_port(ip: str, port: int, timeout: float) -> dict | None:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            result = s.connect_ex((ip, port))
            if result == 0:
                service = COMMON_SERVICES.get(port, "Unknown")
                banner = grab_banner(ip, port, timeout)
                return {
                    "port": port,
                    "state": "open",
                    "service": service,
                    "banner": banner,
                }
    except (socket.error, OSError):
        pass
    return None


def run_scan(target: str, ports: range, threads: int, timeout: float) -> list[dict]:
    ip = resolve_target(target)
    open_ports = []

    print(f"\n{'=' * 60}")
    print(f"  Port Scanner v1.0")
    print(f"{'=' * 60}")
    print(f"  Target     : {target} ({ip})")
    print(f"  Port Range : {ports.start}-{ports.stop - 1}")
    print(f"  Threads    : {threads}")
    print(f"  Started    : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"{'=' * 60}\n")

    lock = threading.Lock()
    scanned = [0]
    total = len(ports)

    def scan_and_report(port):
        result = scan_port(ip, port, timeout)
        with lock:
            scanned[0] += 1
            if scanned[0] % 500 == 0 or scanned[0] == total:
                pct = (scanned[0] / total) * 100
                print(f"  Progress: {scanned[0]}/{total} ports scanned ({pct:.1f}%)", end="\r")
        return result

    with ThreadPoolExecutor(max_workers=threads) as executor:
        futures = {executor.submit(scan_and_report, port): port for port in ports}
        for future in as_completed(futures):
            result = future.result()
            if result:
                open_ports.append(result)
                print(f"  [+] Port {result['port']:>5}/tcp  OPEN  {result['service']:<15} {result['banner']}")

    return sorted(open_ports, key=lambda x: x["port"])


def print_summary(open_ports: list[dict], duration: float):
    print(f"\n\n{'=' * 60}")
    print(f"  SCAN COMPLETE — {len(open_ports)} open port(s) found")
    print(f"  Duration: {duration:.2f} seconds")
    print(f"{'=' * 60}")

    if open_ports:
        print(f"\n  {'PORT':<10} {'STATE':<10} {'SERVICE':<15} {'BANNER'}")
        print(f"  {'-'*10} {'-'*10} {'-'*15} {'-'*30}")
        for p in open_ports:
            print(f"  {p['port']:<10} {p['state']:<10} {p['service']:<15} {p['banner']}")

    risky_ports = {21, 23, 135, 139, 445, 3389}
    found_risky = [p for p in open_ports if p["port"] in risky_ports]
    if found_risky:
        print(f"\n  [!] SECURITY NOTES:")
        for p in found_risky:
            print(f"      - Port {p['port']} ({p['service']}): Consider restricting access or disabling if not needed.")
    print()


def parse_ports(port_str: str) -> range:
    if "-" in port_str:
        start, end = port_str.split("-", 1)
        return range(int(start), int(end) + 1)
    else:
        p = int(port_str)
        return range(p, p + 1)


def main():
    parser = argparse.ArgumentParser(
        description="Network Port Scanner — Scan a target host for open ports.",
        epilog="Example: python port_scanner.py 192.168.1.1 -p 1-1000 -t 100",
    )
    parser.add_argument("target", help="Target IP address or hostname")
    parser.add_argument("-p", "--ports", default="1-1024", help="Port range (default: 1-1024)")
    parser.add_argument("-t", "--threads", type=int, default=100, help="Number of threads (default: 100)")
    parser.add_argument("--timeout", type=float, default=1.0, help="Socket timeout in seconds (default: 1.0)")

    args = parser.parse_args()

    ports = parse_ports(args.ports)
    start_time = datetime.now()
    open_ports = run_scan(args.target, ports, args.threads, args.timeout)
    duration = (datetime.now() - start_time).total_seconds()
    print_summary(open_ports, duration)


if __name__ == "__main__":
    main()
