
"""Synthetic and CSV-based incident feed with salted commitments.

Incident data can be generated deterministically for experiments
or loaded from a user-provided CSV file.

Each incident receives a cryptographically secure 256-bit nonce.
Nonces must be retained securely in off-chain storage.

Legacy unsalted records can optionally be generated to reproduce
previous experimental results.
"""

from __future__ import annotations

import csv
from pathlib import Path

from merkle import generate_nonce, hash_incident


ATTACKS = (
    "DDoS",
    "Unauthorized Access",
    "Ransomware",
    "Insider",
    "Phishing",
    "MitM",
)

RISKS = (
    "Low",
    "Medium",
    "High",
)

RESERVED_FIELDS = {
    "_nonce",
    "_record_index",
}


def prepare_incident(
    incident: dict,
    *,
    salted: bool = True,
) -> dict:
    """Prepare an incident for cryptographic registration."""

    if not isinstance(incident, dict):
        raise TypeError("Incident must be a dictionary")

    if "_nonce" in incident:
        raise ValueError("Incident already contains a nonce")

    record = dict(incident)

    if salted:
        record["_nonce"] = generate_nonce().hex()

    return record


def make_incidents(
    n: int,
    csv_file: str | None = None,
    *,
    salted: bool = True,
) -> list[dict]:
    """Generate or load n incident records."""

    if not isinstance(n, int) or isinstance(n, bool):
        raise TypeError("n must be an integer")

    if n < 1:
        raise ValueError("n must be positive")

    if csv_file:

        path = Path(csv_file)

        with path.open(
            newline="",
            encoding="utf-8-sig",
        ) as stream:

            reader = csv.DictReader(stream)

            if not reader.fieldnames:
                raise ValueError("CSV has no valid header")

            if len(set(reader.fieldnames)) != len(
                reader.fieldnames
            ):
                raise ValueError("Duplicate CSV column names")

            conflicts = RESERVED_FIELDS.intersection(
                reader.fieldnames
            )

            if conflicts:
                raise ValueError(
                    f"Reserved CSV fields: {sorted(conflicts)}"
                )

            result = []

            for i, record in enumerate(reader):

                if None in record or any(
                    value is None
                    for value in record.values()
                ):
                    raise ValueError(
                        f"Malformed CSV row: {i + 2}"
                    )

                incident = {
                    **record,
                    "_record_index": i,
                }

                result.append(
                    prepare_incident(
                        incident,
                        salted=salted,
                    )
                )

                if len(result) == n:
                    break

        if len(result) < n:
            raise ValueError(
                f"Input CSV has only {len(result)} "
                f"records; need {n}"
            )

        return result

    result = []

    for i in range(n):

        incident = {
            "incident_id": f"INC-{i:08d}",
            "source": "SYNTHETIC_TEST_DATA",
            "attack_type": ATTACKS[i % len(ATTACKS)],
            "risk_level": RISKS[(i * 7) % len(RISKS)],
            "detected_at_utc": (
                f"2026-10-{(i % 28) + 1:02d}"
                f"T{(i % 24):02d}:00:00Z"
            ),
        }

        result.append(
            prepare_incident(
                incident,
                salted=salted,
            )
        )

    return result


def make_commitments(
    incidents: list[dict],
    *,
    require_nonce: bool = True,
) -> list[bytes]:
    """Compute commitments for a collection of incidents."""

    return [
        hash_incident(
            incident,
            require_nonce=require_nonce,
        )
        for incident in incidents
    ]


def public_commitment(
    incident: dict,
) -> dict:
    """Return only the commitment intended for registration.

    The incident payload and nonce remain off-chain.
    """

    commitment = hash_incident(
        incident,
        require_nonce=True,
    )

    return {
        "commitment": "0x" + commitment.hex(),
    }
