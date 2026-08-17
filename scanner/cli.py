"""CLI entry point: authorized-use TCP scan + banner grab + local CVE lookup."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict

from scanner.port_scanner import TOP_PORTS, is_private_or_loopback, parse_port_spec, scan_host
from scanner.vuln_lookup import lookup

BANNER = r"""
 ____  _____ ____ ___  _   _
|  _ \| ____/ ___/ _ \| \ | |
| |_) |  _|| |  | | | |  \| |
|  _ <| |__| |__| |_| | |\  |
|_| \_\_____\____\___/|_| \_|  recon-vuln-scanner
"""

DISCLAIMER = (
    "For authorized security testing and educational use only. Scanning systems "
    "you do not own or have explicit written permission to test may be illegal."
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="recon-vuln-scanner",
        description="Multi-threaded TCP port scanner with banner grabbing and local CVE lookup.",
    )
    parser.add_argument("target", help="Hostname or IP address to scan")
    parser.add_argument(
        "-p", "--ports", default=None,
        help="Port spec, e.g. '22,80,443' or '1-1024'. Defaults to a top-ports list.",
    )
    parser.add_argument("-t", "--timeout", type=float, default=1.0, help="Per-port connect timeout in seconds")
    parser.add_argument("-w", "--workers", type=int, default=100, help="Max concurrent worker threads")
    parser.add_argument("-o", "--output", help="Write JSON report to this path")
    parser.add_argument(
        "--yes-i-am-authorized", action="store_true",
        help="Required to scan a target that is not loopback/private (RFC1918) address space.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    print(BANNER)
    print(DISCLAIMER + "\n")

    if not is_private_or_loopback(args.target) and not args.yes_i_am_authorized:
        print(
            f"Refusing to scan '{args.target}': it does not resolve to a loopback/private address.\n"
            "Re-run with --yes-i-am-authorized to confirm you have explicit permission to scan it.",
            file=sys.stderr,
        )
        return 2

    ports = parse_port_spec(args.ports) if args.ports else TOP_PORTS
    print(f"Scanning {args.target} on {len(ports)} port(s)...\n")

    result = scan_host(args.target, ports=ports, timeout=args.timeout, max_workers=args.workers)

    report_rows = []
    if not result.open_ports:
        print("No open ports found.")
    for pr in result.open_ports:
        matches = lookup(pr.banner, pr.service_guess)
        print(f"[OPEN] {pr.port:>5}/tcp  service={pr.service_guess or '?':<10} banner={pr.banner[:60]!r}")
        for m in matches:
            print(f"        !! {m.cve_id} ({m.severity}): {m.summary}")
        report_rows.append(
            {
                **asdict(pr),
                "cve_matches": [asdict(m) for m in matches],
            }
        )

    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            json.dump({"target": args.target, "results": report_rows}, f, indent=2)
        print(f"\nJSON report written to {args.output}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
