# recon-vuln-scanner

A multi-threaded TCP port scanner with service banner grabbing and offline CVE
matching — built to demonstrate core network-reconnaissance and
vulnerability-triage workflows used in authorized penetration testing.

> **Authorized use only.** Scanning hosts you do not own or do not have
> explicit written permission to test may be illegal. The tool refuses to
> scan any target outside loopback/private (RFC1918) address space unless you
> pass `--yes-i-am-authorized`.

## Features

- **Concurrent TCP connect scan** (`ThreadPoolExecutor`) across a top-ports
  list or a custom port spec (`22,80,443` / `1-1024` / mixed).
- **Banner grabbing** — reads the service greeting, or sends a minimal
  `HEAD /` for HTTP(S) ports that don't speak first.
- **Offline CVE lookup** (`data/cve_db.json`) — matches the grabbed banner
  against a curated set of well-known, publicly documented CVEs (Heartbleed,
  the vsFTPd 2.3.4 backdoor, Apache path traversal, SambaCry, etc.) with no
  dependency on a third-party API or network call, so results are
  deterministic and reviewable.
- **Built-in scope guardrail** — refuses non-private targets by default.
- **JSON report export** for pipeline integration.
- Zero third-party runtime dependencies (Python standard library only).

## Installation

```bash
git clone https://github.com/rash-aad/recon-vuln-scanner.git
cd recon-vuln-scanner
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt   # only needed to run the test suite
```

## Usage

```bash
# Scan the top-ports list on localhost
python -m scanner.cli 127.0.0.1

# Scan a custom port range with a JSON report
python -m scanner.cli 192.168.1.10 -p 1-1024 -o report.json

# Scanning a public/non-private target requires explicit confirmation
python -m scanner.cli example.com --yes-i-am-authorized
```

Example output:

```
[OPEN]    22/tcp  service=ssh        banner='SSH-2.0-OpenSSH_7.2'
        !! CVE-2016-6210 (medium): OpenSSH before 7.3 allows remote attackers to enumerate...
[OPEN]    80/tcp  service=http       banner='HTTP/1.1 200 OK...'
```

## How it works

1. `port_scanner.py` resolves the target, fans out `connect_ex()` calls
   across a thread pool, and grabs a short banner from each open socket.
2. `vuln_lookup.py` loads `data/cve_db.json` and substring-matches the
   service name + version fragment found in the banner against known
   vulnerable signatures.
3. `cli.py` wires the two together, enforces the authorization guardrail,
   and prints/exports the combined report.

## Testing

```bash
python -m pytest tests/ -v
```

Tests cover port-spec parsing, the private/loopback scope guard, an
in-process echo-server scan (validates real open/closed detection and
banner capture), and CVE-matching logic against known banners.

## Tech stack

Python 3.12 · `socket` · `concurrent.futures` · `ipaddress` · `pytest`

## Disclaimer

Built for educational purposes and authorized security assessments only.
The CVE dataset is a small curated sample, not a substitute for a live feed
like the NVD; extend `data/cve_db.json` for broader coverage.
