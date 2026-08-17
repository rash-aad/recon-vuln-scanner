"""Multi-threaded TCP connect-scanner with banner grabbing."""

from __future__ import annotations

import ipaddress
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field

TOP_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 465, 587,
    993, 995, 1433, 1521, 2049, 2121, 3306, 3389, 5432, 5900, 6379, 8080,
    8443, 27017,
]


@dataclass
class PortResult:
    port: int
    state: str
    banner: str = ""
    service_guess: str = ""


@dataclass
class ScanResult:
    target: str
    open_ports: list[PortResult] = field(default_factory=list)


def is_private_or_loopback(host: str) -> bool:
    """Resolve host and check whether every A record is loopback/private/link-local.

    Used to gate scans of non-authorized public targets by default.
    """
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return False
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if not (ip.is_loopback or ip.is_private or ip.is_link_local):
            return False
    return True


def grab_banner(sock: socket.socket, port: int) -> str:
    """Best-effort banner grab: some services speak first, others need a nudge."""
    try:
        sock.settimeout(1.2)
        banner = sock.recv(256)
        if not banner and port in (80, 8080, 443, 8443):
            sock.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
            banner = sock.recv(512)
        return banner.decode(errors="replace").strip()
    except (socket.timeout, OSError):
        return ""


def scan_port(host: str, port: int, timeout: float) -> PortResult:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        result = sock.connect_ex((host, port))
        if result != 0:
            return PortResult(port=port, state="closed")
        banner = grab_banner(sock, port)
        try:
            service_guess = socket.getservbyport(port)
        except OSError:
            service_guess = ""
        return PortResult(port=port, state="open", banner=banner, service_guess=service_guess)


def scan_host(
    host: str,
    ports: list[int] | None = None,
    timeout: float = 1.0,
    max_workers: int = 100,
) -> ScanResult:
    ports = ports or TOP_PORTS
    result = ScanResult(target=host)
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = {pool.submit(scan_port, host, p, timeout): p for p in ports}
        for future in as_completed(futures):
            port_result = future.result()
            if port_result.state == "open":
                result.open_ports.append(port_result)
    result.open_ports.sort(key=lambda r: r.port)
    return result


def parse_port_spec(spec: str) -> list[int]:
    """Parse '22,80,443' or '1-1024' or a mix '1-100,443,8080' into a port list."""
    ports: set[int] = set()
    for chunk in spec.split(","):
        chunk = chunk.strip()
        if "-" in chunk:
            start, end = chunk.split("-", 1)
            ports.update(range(int(start), int(end) + 1))
        elif chunk:
            ports.add(int(chunk))
    return sorted(p for p in ports if 0 < p < 65536)
