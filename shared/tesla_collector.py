"""US Tesla safety recalls, from the regulator's public make/model/year API."""

from __future__ import annotations

import json
import logging
import time
from datetime import datetime, timezone

import requests

from shared.advisory_collector import envelope
from shared.delivery import load_state, push_incremental

SLUG = "tesla_vehicle_recalls"
API = "https://api.nhtsa.gov/recalls/recallsByVehicle"
MODELS = {
    "MODEL S": 2012,
    "MODEL X": 2016,
    "MODEL 3": 2017,
    "MODEL Y": 2020,
    "CYBERTRUCK": 2024,
}


def recall_rows(response):
    # This API returns HTTP 400 for some valid make/model/year combinations
    # with no campaigns (observed for Model S 2026). Recognize only its exact
    # successful-empty envelope; auth, throttle and malformed errors still fail.
    data = response.json()
    empty = {"Count": 0, "Message": "Results returned successfully", "results": []}
    if response.status_code == 400 and data == empty:
        return []
    response.raise_for_status()
    rows = data["results"]
    if not isinstance(rows, list) or int(data["Count"]) != len(rows):
        raise ValueError("Incomplete NHTSA response")
    return rows


def normalize(row, vehicles):
    identifier = row["NHTSACampaignNumber"]
    summary = row["Summary"]
    body = "\n\n".join(
        f"{key}: {row.get(key, '')}"
        for key in [
            "Manufacturer",
            "Component",
            "Summary",
            "Consequence",
            "Remedy",
            "Notes",
        ]
    )
    body += "\n\nUS model years queried for this campaign:\n" + json.dumps(
        sorted(vehicles), ensure_ascii=False
    )
    published = (
        datetime.strptime(row["ReportReceivedDate"], "%d/%m/%Y")
        .replace(tzinfo=timezone.utc)
        .isoformat()
    )
    return envelope(
        SLUG,
        identifier,
        f"https://www.nhtsa.gov/recalls?nhtsaId={identifier}",
        f"Tesla US recall {identifier}: {row.get('Component', '')}",
        body,
        published,
        labels=["vendor:tesla", "region:us", "vehicle-safety"]
        + (["ota-update"] if row.get("overTheAirUpdate") else []),
        topics=["vehicle-safety", "product-recall"],
        extra={
            "region": "US",
            "risk_type": "vehicle_safety_recall",
            "not_a_cybersecurity_classification": True,
            "campaign_number": identifier,
            "component": row.get("Component"),
            "ota_update": row.get("overTheAirUpdate"),
            "park_it": row.get("parkIt"),
            "park_outside": row.get("parkOutSide"),
            "queried_vehicles": sorted(vehicles),
            "summary": summary,
            "consequence": row.get("Consequence"),
            "remedy": row.get("Remedy"),
        },
    )


def run():
    logging.basicConfig(level=logging.INFO)
    campaigns = {}
    vehicles = {}
    last_request = None
    # Include older vehicles still in service and next model year; exclude VIN
    # lookups and do not infer that all recalls are cyber vulnerabilities.
    with requests.Session() as session:
        for model, first_year in MODELS.items():
            for year in range(first_year, datetime.now(timezone.utc).year + 2):
                if last_request is not None:
                    time.sleep(max(0, 1 - (time.monotonic() - last_request)))
                last_request = time.monotonic()
                response = session.get(
                    API,
                    params={"make": "TESLA", "model": model, "modelYear": year},
                    headers={"User-Agent": "SecLensCollector/2.2 (Tesla recalls)"},
                    timeout=20,
                )
                rows = recall_rows(response)
                for row in rows:
                    if row["Make"].upper() != "TESLA":
                        raise ValueError("Unexpected NHTSA vehicle make")
                    identifier = row["NHTSACampaignNumber"]
                    campaigns[identifier] = row
                    vehicles.setdefault(identifier, set()).add(f"{model} {year}")
    if not campaigns:
        raise ValueError("Unexpected empty Tesla recall catalog")
    items = [normalize(row, vehicles[key]) for key, row in sorted(campaigns.items())]
    result = push_incremental(SLUG, items, state=load_state(SLUG))
    logging.info("Tesla US safety recalls: campaigns=%s result=%s", len(items), result)
