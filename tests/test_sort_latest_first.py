from dotenv import load_dotenv

from process_database import sort_latest_first

load_dotenv()


def test_latest_modified_first_with_cve_id_tie_break_and_undated_last():
    rows = [
        {"cve_id": "CVE-2020-1", "last_modified": "2026-01-01 00:00:00"},
        {"cve_id": "CVE-2023-42334", "last_modified": "2026-09-01 12:00:00"},
        {"cve_id": "CVE-2019-5", "last_modified": "N/A"},
        {"cve_id": "CVE-2023-4984", "last_modified": "2026-09-01 12:00:00"},
        {"cve_id": "CVE-2026-7", "last_modified": "2026-09-20 08:30:00"},
    ]

    sort_latest_first(rows, [])

    assert [row["cve_id"] for row in rows] == [
        "CVE-2026-7",
        "CVE-2023-4984",  # tie on date: numeric cve_id order, not lexical
        "CVE-2023-42334",
        "CVE-2020-1",
        "CVE-2019-5",
    ]


def test_cpe_rows_follow_parent_order_and_stay_grouped():
    rows = [
        {"cve_id": "CVE-2020-1", "last_modified": "2026-01-01 00:00:00"},
        {"cve_id": "CVE-2026-7", "last_modified": "2026-09-20 08:30:00"},
    ]
    cpe_rows = [
        {"cve_id": "CVE-2020-1", "criteria": "a"},
        {"cve_id": "CVE-2026-7", "criteria": "b"},
        {"cve_id": "CVE-2020-1", "criteria": "c"},
        {"cve_id": "CVE-2026-7", "criteria": "d"},
    ]

    sort_latest_first(rows, cpe_rows)

    assert [(row["cve_id"], row["criteria"]) for row in cpe_rows] == [
        ("CVE-2026-7", "b"),
        ("CVE-2026-7", "d"),
        ("CVE-2020-1", "a"),
        ("CVE-2020-1", "c"),
    ]
