"""Reproducible synthetic incident feed or an optional user-provided CSV feed."""
from __future__ import annotations
import csv
from pathlib import Path

ATTACKS = ("DDoS", "Unauthorized Access", "Ransomware", "Insider", "Phishing", "MitM")
RISKS = ("Low", "Medium", "High")


def make_incidents(n: int, csv_file: str | None = None) -> list[dict]:
    if n < 1:
        raise ValueError("n must be positive")
    if csv_file:
        path = Path(csv_file)
        with path.open(newline="", encoding="utf-8-sig") as stream:
            reader = csv.DictReader(stream)
            result = []
            for i, record in enumerate(reader):
                # Provenance: `_record_index` prevents identical input rows from collapsing.
                result.append({"_record_index": i, **record})
                if len(result) == n:
                    break
        if len(result) < n:
            raise ValueError(f"Input CSV has only {len(result)} records; need {n}")
        return result
    return [{
        "incident_id": f"INC-{i:08d}",
        "source": "SYNTHETIC_TEST_DATA",
        "attack_type": ATTACKS[i % len(ATTACKS)],
        "risk_level": RISKS[(i * 7) % len(RISKS)],
        "detected_at_utc": f"2026-10-{(i % 28) + 1:02d}T{(i % 24):02d}:00:00Z",
    } for i in range(n)]
