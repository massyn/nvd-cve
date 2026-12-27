"""Read the CSV datasets once and save everything the website needs to show them.

This is the slow part of building the site. Its output holds nothing specific
to where the site is hosted, so website.py can render any number of sites from
it without reading the datasets again.
"""

import csv
import gzip
import json
import logging
import os
from collections import Counter
from datetime import datetime, timezone
from itertools import islice

import yaml
from dotenv import load_dotenv

from emergency import (
    DEFAULT_EMERGENCY_DAYS,
    DEFAULT_PRODUCTS_PATH,
    find_emergencies,
    load_products,
)
from paged_csv import page_paths

logger = logging.getLogger(__name__)

DATA_DIR = "dist"
SITE_DATA_PATH = os.path.join(".cache", "site_data.json")
DBT_SCHEMA_PATH = os.path.join("dbt", "schema.yml")

DATE_FORMAT = "%Y-%m-%d %H:%M:%S"
CVE_PAGE_URL = "cve.html?id={cve_id}"
SAMPLE_ROW_COUNT = 10

CHART_MONTHS = 24
SEVERITY_LEVELS = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
TOP_CWE_COUNT = 8
UNKNOWN_STATUS = "Unknown"


def load_dbt_model_schema(model_name: str, schema_path: str = DBT_SCHEMA_PATH) -> list[dict]:
    """Return [{column, type, description}, ...] for a model in the dbt schema.yml.

    dbt's schema.yml is the single source of truth for table structure; this
    just reshapes it into the {column, type, description} rows the schema
    page template expects.
    """
    with open(schema_path, encoding="utf-8") as f:
        doc = yaml.safe_load(f)

    model = next(m for m in doc["models"] if m["name"] == model_name)
    return [
        {
            "column": column["name"],
            "type": column["data_type"],
            "description": column["description"],
        }
        for column in model["columns"]
    ]


def read_rows(data_dir: str) -> list[dict]:
    """Read and concatenate every cve_summary.<page>.csv.gz file, in page order."""
    rows: list[dict] = []
    for path in page_paths(data_dir, "cve_summary"):
        with gzip.open(path, "rt", newline="", encoding="utf-8") as f:
            rows.extend(csv.DictReader(f))
    return rows


def count_rows(data_dir: str, prefix: str) -> int:
    """Count the data rows across every <prefix>.<page>.csv.gz file."""
    total = 0
    for path in page_paths(data_dir, prefix):
        with gzip.open(path, "rt", newline="", encoding="utf-8") as f:
            total += sum(1 for _ in csv.DictReader(f))
    return total


def read_first_rows(data_dir: str, prefix: str, count: int) -> list[dict]:
    """Return the first `count` rows of <prefix>.1.csv.gz, i.e. the most recently modified."""
    paths = page_paths(data_dir, prefix)
    if not paths:
        return []
    with gzip.open(paths[0], "rt", newline="", encoding="utf-8") as f:
        return list(islice(csv.DictReader(f), count))


def most_recent(rows: list[dict], date_field: str) -> tuple[str, str]:
    """Return (cve_id, date_str) for the row with the latest value in date_field."""
    latest_cve_id = "N/A"
    latest_date = None
    for row in rows:
        date_str = row.get(date_field, "N/A")
        if date_str == "N/A":
            continue
        parsed = datetime.strptime(date_str, DATE_FORMAT).replace(tzinfo=timezone.utc)
        if latest_date is None or parsed > latest_date:
            latest_date = parsed
            latest_cve_id = row["cve_id"]

    return latest_cve_id, latest_date.strftime(DATE_FORMAT) if latest_date else "N/A"


def page_filenames(data_dir: str, prefix: str) -> list[str]:
    """Return the <prefix>.<page>.csv.gz filenames in data_dir, in page order."""
    return [os.path.basename(path) for path in page_paths(data_dir, prefix)]


def month_key(date_str: str) -> str | None:
    """Return the 'YYYY-MM' bucket for a DATE_FORMAT string, or None if unparseable."""
    if date_str == "N/A":
        return None
    return datetime.strptime(date_str, DATE_FORMAT).strftime("%Y-%m")


def last_n_month_keys(rows: list[dict], n: int) -> list[str]:
    """Return the last n 'YYYY-MM' keys ending at the most recent complete published month.

    The current calendar month is excluded: it is only part-way through, so
    its low volume would show as a misleading drop at the end of the charts.
    """
    current_month = datetime.now(timezone.utc).strftime("%Y-%m")
    published_keys = [month_key(row.get("published", "N/A")) for row in rows]
    latest = max((k for k in published_keys if k and k < current_month), default=None)
    if latest is None:
        return []
    anchor = datetime.strptime(latest, "%Y-%m")
    keys = []
    for offset in range(n - 1, -1, -1):
        year = anchor.year + (anchor.month - 1 - offset) // 12
        month = (anchor.month - 1 - offset) % 12 + 1
        keys.append(f"{year:04d}-{month:02d}")
    return keys


def build_chart_data(rows: list[dict]) -> dict:
    """Aggregate cve_summary rows into the series consumed by the home page charts."""
    months = last_n_month_keys(rows, CHART_MONTHS)
    month_set = set(months)

    recent_rows = [row for row in rows if month_key(row.get("published", "N/A")) in month_set]

    volume = Counter(month_key(row["published"]) for row in recent_rows)
    kev_counts = Counter(
        month_key(row["published"]) for row in recent_rows if row.get("is_kev") == "1"
    )
    severity_counts = {level: Counter() for level in SEVERITY_LEVELS}
    for row in recent_rows:
        severity = row.get("base_severity", "")
        if severity in severity_counts:
            severity_counts[severity][month_key(row["published"])] += 1

    # Current NVD status of the CVEs published in each month, as a share of
    # that month's volume, so a rising share of Rejected/Deferred shows up.
    status_by_month: dict[str, Counter] = {m: Counter() for m in months}
    for row in recent_rows:
        status_by_month[month_key(row["published"])][row.get("vuln_status") or UNKNOWN_STATUS] += 1
    status_totals = Counter()
    for counter in status_by_month.values():
        status_totals.update(counter)
    statuses = [status for status, _ in status_totals.most_common()]

    cwe_counter = Counter(
        row["cwe"] for row in recent_rows if row.get("cwe") and row["cwe"] != "N/A"
    )
    top_cwe = cwe_counter.most_common(TOP_CWE_COUNT)
    other_cwe_count = sum(cwe_counter.values()) - sum(count for _, count in top_cwe)

    attack_vector_counts = {
        "Network": sum(1 for row in recent_rows if row.get("is_remote") == "1"),
        "Adjacent": sum(1 for row in recent_rows if row.get("is_adjacent") == "1"),
        "Local": sum(1 for row in recent_rows if row.get("is_local") == "1"),
        "Physical": sum(1 for row in recent_rows if row.get("is_physical") == "1"),
    }

    return {
        "months": months,
        "monthly_volume": [volume.get(m, 0) for m in months],
        "kev_counts": [kev_counts.get(m, 0) for m in months],
        "severity_series": {
            level: [severity_counts[level].get(m, 0) for m in months]
            for level in SEVERITY_LEVELS
        },
        "status_labels": statuses,
        "status_counts": {
            status: [status_by_month[m].get(status, 0) for m in months] for status in statuses
        },
        "status_percent": {
            status: [
                round(100 * status_by_month[m].get(status, 0) / volume[m], 2) if volume[m] else 0
                for m in months
            ]
            for status in statuses
        },
        "cwe_labels": [cwe for cwe, _ in top_cwe] + (["Other"] if other_cwe_count > 0 else []),
        "cwe_counts": [count for _, count in top_cwe]
        + ([other_cwe_count] if other_cwe_count > 0 else []),
        "attack_vector_labels": list(attack_vector_counts.keys()),
        "attack_vector_counts": list(attack_vector_counts.values()),
    }


def build_site_data(data_dir: str) -> dict:
    """Return everything the website shows that does not depend on where it is hosted."""
    rows = read_rows(data_dir)
    last_published_cve, last_published_date = most_recent(rows, "published")
    last_modified_cve, last_modified_date = most_recent(rows, "last_modified")
    schema = load_dbt_model_schema("cve_summary")
    cve_cpe_schema = load_dbt_model_schema("cve_cpe")
    emergency_days = int(os.getenv("EMERGENCY_DAYS", DEFAULT_EMERGENCY_DAYS))
    products = load_products(os.getenv("URGENT_PRODUCTS_PATH", DEFAULT_PRODUCTS_PATH))
    emergencies = find_emergencies(
        rows, datetime.now(timezone.utc), emergency_days, products
    )

    return {
        "generated_at": datetime.now(timezone.utc).strftime(DATE_FORMAT),
        "chart_data": build_chart_data(rows),
        "record_count": len(rows),
        "emergency_days": emergency_days,
        "emergencies": [
            {**row, "cve_url": CVE_PAGE_URL.format(cve_id=row["cve_id"])}
            for row in emergencies
        ],
        "row_counts": {
            "cve_summary": len(rows),
            "cve_cpe": count_rows(data_dir, "cve_cpe"),
        },
        "last_published_cve": last_published_cve,
        "last_published_url": CVE_PAGE_URL.format(cve_id=last_published_cve),
        "last_published_date": last_published_date,
        "last_modified_cve": last_modified_cve,
        "last_modified_url": CVE_PAGE_URL.format(cve_id=last_modified_cve),
        "last_modified_date": last_modified_date,
        "summary_files": page_filenames(data_dir, "cve_summary"),
        "cpe_files": page_filenames(data_dir, "cve_cpe"),
        "schema": schema,
        "cve_cpe_schema": cve_cpe_schema,
        "sample_columns": [field["column"] for field in schema],
        "sample_rows": [
            {**row, "cve_url": CVE_PAGE_URL.format(cve_id=row["cve_id"])}
            for row in rows[:SAMPLE_ROW_COUNT]
        ],
        "cpe_sample_columns": [field["column"] for field in cve_cpe_schema],
        "cpe_sample_rows": [
            {**row, "cve_url": CVE_PAGE_URL.format(cve_id=row["cve_id"])}
            for row in read_first_rows(data_dir, "cve_cpe", SAMPLE_ROW_COUNT)
        ],
    }


def main(data_dir: str = DATA_DIR, site_data_path: str = SITE_DATA_PATH) -> None:
    logger.info("Summarising datasets in %s", data_dir)
    site_data = build_site_data(data_dir)

    os.makedirs(os.path.dirname(site_data_path) or ".", exist_ok=True)
    with open(site_data_path, "w", encoding="utf-8") as f:
        json.dump(site_data, f)
    logger.info("Wrote %s", site_data_path)


if __name__ == "__main__":
    load_dotenv()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    main()
