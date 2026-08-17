"""Local CVE lookup: matches a service banner against a curated JSON dataset.

This is intentionally offline (no NVD API dependency) so the tool works without
network access to a third party and gives deterministic, reviewable results.
Extend data/cve_db.json to add more signatures.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

DEFAULT_DB_PATH = Path(__file__).resolve().parent.parent / "data" / "cve_db.json"


@dataclass
class CveMatch:
    cve_id: str
    severity: str
    summary: str
    reference: str


def load_db(path: Path = DEFAULT_DB_PATH) -> list[dict]:
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def lookup(banner: str, service_guess: str, db: list[dict] | None = None) -> list[CveMatch]:
    """Return CVE matches whose service name and version substring appear in the banner."""
    db = db if db is not None else load_db()
    haystack = f"{banner} {service_guess}".lower()
    matches: list[CveMatch] = []
    for entry in db:
        if entry["service"] not in haystack:
            continue
        version_patterns = entry.get("version_contains", [""])
        # An empty-string pattern means "match on service name alone" (e.g. bare Redis/Telnet exposure).
        if any(pattern and pattern in haystack for pattern in version_patterns) or version_patterns == [""]:
            for cve in entry["cves"]:
                matches.append(
                    CveMatch(
                        cve_id=cve["id"],
                        severity=cve["severity"],
                        summary=cve["summary"],
                        reference=cve["reference"],
                    )
                )
    return matches
