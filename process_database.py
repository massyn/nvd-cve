import argparse
import csv
import gzip
import io
import json
import logging
import os
import re
import sys
import urllib.request
from collections import Counter
from datetime import datetime, timezone

from dotenv import load_dotenv

from paged_csv import DEFAULT_MAX_PAGE_MB, write_paged_csv

load_dotenv()

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
logger = logging.getLogger(__name__)

OUTPUT_DIR = "dist"


def safe_path(path: str) -> str:
    """Resolve `path` and ensure it stays within the current working directory."""
    resolved = os.path.realpath(path)
    base_dir = os.path.realpath(os.getcwd())
    if resolved != base_dir and not resolved.startswith(base_dir + os.sep):
        raise ValueError(f"path {path!r} is outside the allowed directory")
    return resolved

EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
HTTP_HEADERS = {"User-Agent": "Mozilla/5.0"}

CVE_CPE_FIELDNAMES = [
    "cve_id",
    "criteria",
    "vendor",
    "product",
    "version",
    "version_start_including",
    "version_start_excluding",
    "version_end_including",
    "version_end_excluding",
    "vulnerable",
]

CSV_FIELDNAMES = [
    "cve_id",
    "published",
    "last_modified",
    "vuln_status",
    "is_app",
    "is_os",
    "is_hardware",
    "product",
    "cwe",
    "cvss_version",
    "base_score",
    "base_severity",
    "is_remote",
    "is_adjacent",
    "is_local",
    "is_physical",
    "requires_auth",
    "requires_user_interaction",
    "ssvc_exploitation",
    "ssvc_automatable",
    "has_patch_reference",
    "cvss_vector",
    "epss",
    "epss_percentile",
    "is_kev",
    "kev_date_added",
]


def format_utc(date_str: str) -> str:
    if not date_str or date_str == "N/A":
        return "N/A"
    dt = datetime.fromisoformat(date_str)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return dt.strftime("%Y-%m-%d %H:%M:%S")


def split_cpe(criteria: str) -> list[str]:
    """Split a CPE 2.3 URI on unescaped colons, then unescape each field."""
    fields = re.split(r"(?<!\\):", criteria)
    return [field.replace("\\", "") for field in fields]


def extract_cpes(cve: dict) -> list[tuple[str, str]]:
    """Return (part, product) pairs for every cpeMatch criteria in the CVE's configurations."""
    cpes = []
    for configuration in cve.get("configurations", []):
        for node in configuration.get("nodes", []):
            for cpe_match in node.get("cpeMatch", []):
                criteria = cpe_match.get("criteria", "")
                fields = split_cpe(criteria)
                if len(fields) > 4:
                    cpes.append((fields[2], fields[4]))
    return cpes


def summarize_cpes(cve: dict) -> tuple[int, int, int, str]:
    cpes = extract_cpes(cve)
    if not cpes:
        return 0, 0, 0, "N/A"

    parts_present = {part for part, _product in cpes}
    part_counts = Counter(part for part, _product in cpes)
    most_common_part, _count = part_counts.most_common(1)[0]
    product = next(product for part, product in cpes if part == most_common_part)

    return (
        1 if "a" in parts_present else 0,
        1 if "o" in parts_present else 0,
        1 if "h" in parts_present else 0,
        product,
    )


def sanitise_product_name(product: str) -> str:
    """Strip commas, quote characters, and newlines from a vendor-supplied product name."""
    return re.sub(r"[,\"'\r\n]", "", product).strip()


def extract_affected_product(cve: dict) -> str:
    """Return the first vendor-supplied product name from `affected`, or "N/A"."""
    for affected in cve.get("affected", []):
        for affected_data in affected.get("affectedData", []):
            product = affected_data.get("product")
            if product:
                product = sanitise_product_name(product.strip().lower())
                product = re.sub(r"\b(windows) (\S+) version (\S+)", r"\1_\2_\3", product)
                if product:
                    return product
    return "N/A"


def _walk_cpe_matches(nodes: list[dict]):
    """Yield every cpeMatch entry under nodes, recursing into nested 'children' nodes."""
    for node in nodes:
        yield from node.get("cpeMatch", [])
        yield from _walk_cpe_matches(node.get("children", []))


def extract_cpe_rows(cve: dict, cve_id: str) -> list[dict]:
    """Return one row per cpeMatch entry across all of the CVE's configurations.

    The criteria string is split naively on ':' (index 3 vendor, 4 product,
    5 version); escaped colons within a field are not handled, by design.
    """
    rows = []
    for configuration in cve.get("configurations", []):
        for cpe_match in _walk_cpe_matches(configuration.get("nodes", [])):
            criteria = cpe_match.get("criteria", "")
            fields = criteria.split(":")
            rows.append(
                {
                    "cve_id": cve_id,
                    "criteria": criteria,
                    "vendor": fields[3] if len(fields) > 3 else "",
                    "product": fields[4] if len(fields) > 4 else "",
                    "version": fields[5] if len(fields) > 5 else "*",
                    "version_start_including": cpe_match.get("versionStartIncluding"),
                    "version_start_excluding": cpe_match.get("versionStartExcluding"),
                    "version_end_including": cpe_match.get("versionEndIncluding"),
                    "version_end_excluding": cpe_match.get("versionEndExcluding"),
                    "vulnerable": 1 if cpe_match.get("vulnerable") else 0,
                }
            )
    return rows


CVSS_METRIC_KEYS = ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2")


def summarize_cvss(cve: dict) -> tuple[str, str, str, str]:
    metrics = cve.get("metrics", {})
    for key in CVSS_METRIC_KEYS:
        entries = metrics.get(key, [])
        if not entries:
            continue
        entry = next((e for e in entries if e.get("type") == "Primary"), entries[0])
        cvss_data = entry.get("cvssData", {})
        version = cvss_data.get("version", "N/A")
        base_score = cvss_data.get("baseScore", "N/A")
        base_severity = cvss_data.get("baseSeverity", entry.get("baseSeverity", "N/A"))
        vector_string = cvss_data.get("vectorString", "N/A")
        return version, base_score, base_severity, vector_string

    return "N/A", "N/A", "N/A", "N/A"


def parse_cvss_vector(vector_string: str) -> dict[str, str]:
    """Parse a CVSS vector string (v2 or v3.x/v4) into its metric key:value pairs."""
    metrics = {}
    for segment in vector_string.split("/"):
        if ":" not in segment:
            continue
        key, _sep, value = segment.partition(":")
        metrics[key] = value
    return metrics


def derive_from_vector(vector_string: str) -> dict[str, int | str]:
    if not vector_string or vector_string == "N/A":
        return {
            "is_remote": "",
            "is_adjacent": "",
            "is_local": "",
            "is_physical": "",
            "requires_auth": "",
            "requires_user_interaction": "",
        }

    metrics = parse_cvss_vector(vector_string)
    av = metrics.get("AV", "")

    if "PR" in metrics:
        requires_auth = 1 if metrics["PR"] != "N" else 0
    elif "Au" in metrics:  # CVSS v2
        requires_auth = 1 if metrics["Au"] != "N" else 0
    else:
        requires_auth = ""

    requires_ui = 1 if metrics.get("UI", "N") != "N" else 0 if "UI" in metrics else ""

    return {
        "is_remote": 1 if av == "N" else 0,
        "is_adjacent": 1 if av == "A" else 0,
        "is_local": 1 if av == "L" else 0,
        "is_physical": 1 if av == "P" else 0,
        "requires_auth": requires_auth,
        "requires_user_interaction": requires_ui,
    }


def extract_cwe(cve: dict) -> str:
    """Return the primary CWE ID from the CVE's weaknesses, if any."""
    weaknesses = cve.get("weaknesses", [])
    if not weaknesses:
        return "N/A"

    entry = next((w for w in weaknesses if w.get("type") == "Primary"), weaknesses[0])
    for description in entry.get("description", []):
        if description.get("lang") == "en":
            return description.get("value", "N/A")

    return "N/A"


def extract_ssvc(cve: dict) -> tuple[str, str]:
    """Return (exploitation, automatable) from the CVE's SSVC metric, if present."""
    entries = cve.get("metrics", {}).get("ssvcV203", [])
    if not entries:
        return "N/A", "N/A"

    options = entries[0].get("ssvcData", {}).get("options", [])
    exploitation = "N/A"
    automatable = "N/A"
    for option in options:
        if "exploitation" in option:
            exploitation = option["exploitation"]
        if "automatable" in option:
            automatable = option["automatable"]

    return exploitation, automatable


def extract_reference_tags(cve: dict) -> list[str]:
    tags = []
    for reference in cve.get("references", []):
        tags.extend(reference.get("tags", []))
    return tags


def has_fix_version(cve: dict) -> bool:
    """Return True if a CNA-supplied affected/versions entry states an unaffected
    (fixed) version, either directly or via a version-range change."""
    for affected in cve.get("affected", []):
        for affected_data in affected.get("affectedData", []):
            for version in affected_data.get("versions", []):
                if version.get("status") == "unaffected":
                    return True
                for change in version.get("changes", []):
                    if change.get("status") == "unaffected":
                        return True
    return False


def has_patch_reference(reference_tags: list[str], cve: dict) -> int:
    return 1 if "Patch" in reference_tags or has_fix_version(cve) else 0


def download_epss(url: str = EPSS_URL) -> dict[str, tuple[str, str]]:
    """Download the EPSS bulk scores file and return {cve_id: (epss, percentile)}.

    The file is a gzip CSV with an optional leading "#"-prefixed metadata
    comment line, which is stripped before parsing.
    """
    req = urllib.request.Request(url, headers=HTTP_HEADERS)
    with urllib.request.urlopen(req) as resp:
        raw = resp.read()

    with gzip.open(io.BytesIO(raw)) as f:
        text = f.read().decode("utf-8")

    lines = text.splitlines()
    if lines and lines[0].startswith("#"):
        lines = lines[1:]

    scores = {}
    for row in csv.DictReader(lines):
        scores[row["cve"]] = (row["epss"], row["percentile"])

    logger.info("Downloaded %d EPSS score(s)", len(scores))
    return scores


def download_kev(url: str = KEV_URL) -> dict[str, str]:
    """Download the CISA KEV catalog and return {cve_id: date_added}."""
    req = urllib.request.Request(url, headers=HTTP_HEADERS)
    with urllib.request.urlopen(req) as resp:
        data = json.load(resp)

    kev = {
        entry["cveID"]: entry.get("dateAdded", "N/A")
        for entry in data.get("vulnerabilities", [])
    }

    logger.info("Downloaded %d CISA KEV entr(y/ies)", len(kev))
    return kev


def process_json_file(json_file: str) -> tuple[dict, list[dict]]:
    with open(json_file, "r", encoding="utf-8") as f:
        data = json.load(f)

    cve = data.get("cve", {})
    cve_id = cve.get("id", "N/A")
    vuln_status = cve.get("vulnStatus", "N/A")
    is_app, is_os, is_hardware, product = summarize_cpes(cve)
    if product == "N/A":
        product = extract_affected_product(cve)
    cvss_version, base_score, base_severity, vector_string = summarize_cvss(cve)
    vector_flags = derive_from_vector(vector_string)
    ssvc_exploitation, ssvc_automatable = extract_ssvc(cve)
    reference_tags = extract_reference_tags(cve)
    summary_row = {
        "cve_id": cve_id,
        "published": format_utc(cve.get("published", "N/A")),
        "last_modified": format_utc(cve.get("lastModified", "N/A")),
        "vuln_status": vuln_status,
        "is_app": is_app,
        "is_os": is_os,
        "is_hardware": is_hardware,
        "product": product,
        "cwe": extract_cwe(cve),
        "cvss_version": cvss_version,
        "base_score": base_score,
        "base_severity": base_severity,
        "is_remote": vector_flags["is_remote"],
        "is_adjacent": vector_flags["is_adjacent"],
        "is_local": vector_flags["is_local"],
        "is_physical": vector_flags["is_physical"],
        "requires_auth": vector_flags["requires_auth"],
        "requires_user_interaction": vector_flags["requires_user_interaction"],
        "ssvc_exploitation": ssvc_exploitation,
        "ssvc_automatable": ssvc_automatable,
        "has_patch_reference": has_patch_reference(reference_tags, cve),
        "cvss_vector": vector_string,
        "epss": "N/A",
        "epss_percentile": "N/A",
        "is_kev": 0,
        "kev_date_added": "N/A",
    }
    return summary_row, extract_cpe_rows(cve, cve_id)


def apply_enrichment(
    rows: list[dict],
    epss_scores: dict[str, tuple[str, str]],
    kev: dict[str, str],
) -> None:
    """Left-join EPSS scores and CISA KEV status onto summary rows, in place."""
    for row in rows:
        cve_id = row["cve_id"]
        if cve_id in epss_scores:
            row["epss"], row["epss_percentile"] = epss_scores[cve_id]
        if cve_id in kev:
            row["is_kev"] = 1
            row["kev_date_added"] = format_utc(kev[cve_id])


def cve_id_sort_key(row: dict) -> tuple[int, int, str]:
    """Sort CVE-<year>-<sequence> numerically rather than lexically, so CVE-2023-4984 sorts before CVE-2023-42334."""
    match = re.match(r"CVE-(\d+)-(\d+)$", row["cve_id"])
    if not match:
        return (0, 0, row["cve_id"])
    year, sequence = match.groups()
    return (int(year), int(sequence), "")


def sort_latest_first(rows: list[dict], cpe_rows: list[dict]) -> None:
    """Sort both tables in place, most recently modified CVE first.

    Summary rows are ordered by last_modified descending, ties broken by
    cve_id ascending, with undated (N/A) rows last. cve_cpe has no date of
    its own, so its rows follow their parent CVE's position, keeping each
    CVE's CPE rows together and in their original order.
    """
    # Both sorts are stable (reverse=True included), so the cve_id order
    # from the first survives as the tie-break in the second.
    rows.sort(key=cve_id_sort_key)
    rows.sort(
        key=lambda row: "" if row["last_modified"] == "N/A" else row["last_modified"],
        reverse=True,
    )
    position = {row["cve_id"]: index for index, row in enumerate(rows)}
    cpe_rows.sort(key=lambda row: position[row["cve_id"]])


def main(
    database_dir: str,
    output_dir: str = OUTPUT_DIR,
    max_page_mb: float = DEFAULT_MAX_PAGE_MB,
) -> None:
    logger.info("Scanning %s for CVE records", database_dir)
    rows = []
    cpe_rows = []
    for root, _dirs, files in os.walk(database_dir):
        for filename in files:
            if filename.startswith("CVE-") and filename.endswith(".json"):
                summary_row, file_cpe_rows = process_json_file(
                    os.path.join(root, filename)
                )
                rows.append(summary_row)
                cpe_rows.extend(file_cpe_rows)

    logger.info(
        "Processed %d CVE records (%d CPE match rows)", len(rows), len(cpe_rows)
    )

    epss_scores = download_epss()
    kev = download_kev()
    apply_enrichment(rows, epss_scores, kev)

    sort_latest_first(rows, cpe_rows)

    if output_dir:
        output_dir = safe_path(output_dir)
        os.makedirs(output_dir, exist_ok=True)

    max_page_bytes = int(max_page_mb * 1024 * 1024)
    write_paged_csv(rows, output_dir, "cve_summary", CSV_FIELDNAMES, max_page_bytes)
    write_paged_csv(cpe_rows, output_dir, "cve_cpe", CVE_CPE_FIELDNAMES, max_page_bytes)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Process the NVD CVE database into website datasets.")
    parser.add_argument(
        "--database-dir",
        required=True,
        help="Path to the NVD CVE database directory (e.g. the nvd-cve-src/database checkout).",
    )
    parser.add_argument(
        "--output-dir",
        default=OUTPUT_DIR,
        help=f"Directory to write the generated datasets to (default: {OUTPUT_DIR}).",
    )
    parser.add_argument(
        "--max-page-mb",
        type=float,
        default=DEFAULT_MAX_PAGE_MB,
        help=(
            "Start a new <table>.<page>.csv.gz file once the current one reaches this many MiB "
            f"(default: {DEFAULT_MAX_PAGE_MB}; Cloudflare Pages rejects files over 25 MiB)."
        ),
    )
    return parser.parse_args(argv)


if __name__ == "__main__":
    args = parse_args()

    if not os.path.isdir(args.database_dir):
        logger.error(
            "Database directory not found: %s. Pass the path to the NVD CVE database with --database-dir.",
            args.database_dir,
        )
        sys.exit(1)

    main(args.database_dir, args.output_dir, args.max_page_mb)
