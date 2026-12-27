"""Pick out the CVEs that need urgent patching.

A CVE qualifies when it is in a listed product, is being exploited, can be
reached over the network, and needs neither credentials nor user interaction. CVSS severity is
deliberately not considered. A missing CVSS vector does not exclude a CVE, so
an unscored zero-day is not silently dropped.
"""

from datetime import datetime, timedelta
from fnmatch import fnmatchcase

DEFAULT_EMERGENCY_DAYS = 30
DEFAULT_PRODUCTS_PATH = "etc/urgent_products.txt"


def load_products(path: str) -> list[str]:
    """Return the product patterns in `path`, skipping blank and comment lines."""
    with open(path, encoding="utf-8") as f:
        lines = (line.strip().lower() for line in f)
        return [line for line in lines if line and not line.startswith("#")]


def flagged_date(row: dict) -> str:
    """Return the date a CVE became urgent: its KEV listing, else its publication.

    SSVC carries no date of its own, so publication stands in for it.
    """
    return row["kev_date_added"] if row["is_kev"] == "1" else row["published"]


def find_emergencies(
    rows: list[dict], now: datetime, days: int, products: list[str]
) -> list[dict]:
    """Return qualifying cve_summary rows flagged in the last `days` days, newest first."""
    # Dates are "YYYY-MM-DD HH:MM:SS", so they compare correctly as strings.
    cutoff = (now - timedelta(days=days)).strftime("%Y-%m-%d")
    matches = [
        {**row, "flagged": flagged_date(row)[:10]}
        for row in rows
        if row["vuln_status"] != "Rejected"
        and (row["is_kev"] == "1" or row["ssvc_exploitation"] == "active")
        and row["is_remote"] != "0"
        and row["requires_auth"] != "1"
        and row["requires_user_interaction"] != "1"
        and flagged_date(row) != "N/A"
        and flagged_date(row)[:10] >= cutoff
        and any(fnmatchcase(row["product"].lower(), pattern) for pattern in products)
    ]
    return sorted(matches, key=lambda row: row["flagged"], reverse=True)
