from datetime import datetime, timezone

from emergency import find_emergencies

NOW = datetime(2026, 12, 23, tzinfo=timezone.utc)


def make_row(cve_id: str, **overrides: str) -> dict:
    """An exploited, remote, unauthenticated CVE listed in KEV last week."""
    return {
        "cve_id": cve_id,
        "product": "linux_kernel",
        "vuln_status": "Analyzed",
        "published": "2026-12-10 00:00:00",
        "is_kev": "1",
        "kev_date_added": "2026-12-16 00:00:00",
        "ssvc_exploitation": "none",
        "is_remote": "1",
        "requires_auth": "0",
        "requires_user_interaction": "0",
        **overrides,
    }


def test_only_exploited_remote_unauthenticated_recent_cves_newest_first():
    rows = [
        make_row("kev", product="Windows_10_1607"),
        make_row("unscored", is_remote="", requires_auth="", requires_user_interaction=""),
        make_row(
            "ssvc",
            is_kev="0",
            kev_date_added="N/A",
            ssvc_exploitation="active",
            published="2026-12-20 00:00:00",
        ),
        make_row("old-cve-new-listing", published="2017-01-01 00:00:00"),
        make_row("not-exploited", is_kev="0"),
        make_row("unlisted-product", product="drupal"),
        make_row("local", is_remote="0"),
        make_row("needs-login", requires_auth="1"),
        make_row("needs-click", requires_user_interaction="1"),
        make_row("rejected", vuln_status="Rejected"),
        make_row("listed-long-ago", kev_date_added="2026-10-01 00:00:00"),
    ]

    result = find_emergencies(rows, NOW, days=30, products=["windows*", "linux_kernel"])

    assert [row["cve_id"] for row in result] == [
        "ssvc",
        "kev",
        "unscored",
        "old-cve-new-listing",
    ]
    assert result[0]["flagged"] == "2026-12-20"
