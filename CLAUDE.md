## Writing Style

- Never use an em dash (&mdash; or —) in any text, code, comments, or documentation. Use a comma, colon, parentheses, or split into two sentences instead.

## Architecture

Pipeline, in order:

1. `nvd_client.py` / `sync_database.py` - pull changed CVEs from the NVD API into `database/<year>/<thousands>xxx/CVE-*.json` (one raw NVD record per file, e.g. `CVE-2026-1023` is in `database/2026/1xxx/`).
2. `catchup.py` - backfill pass: walks a local `cvelistV5` clone (https://github.com/CVEProject/cvelistV5) for CVE IDs, checks each against `database/`, and downloads any missing ones via `NVDClient`. Never stores cvelistV5 data itself, only uses it as a source of CVE IDs to check.

3. `process_database.py` -> `summarise.py` -> `website.py` - build the website from `database/` into `dist/` (templates in `templates/`, table schema in `dbt/schema.yml`, urgent products in `etc/urgent_products.txt`).

`.github/workflows/schedule.yml` runs the whole pipeline in one job: sync, commit and push the data, then build and publish. Keep it one job, so the database is only checked out once.

Tests run with `python -m pytest`.

## Patterns to keep up

- HTTP downloads use stdlib `urllib.request` throughout (`nvd_client.py`), not `requests`. Keep new fetches consistent with that.
