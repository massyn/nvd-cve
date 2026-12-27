# cve

[![Daily Build](https://github.com/massyn/nvd-cve/actions/workflows/schedule.yml/badge.svg)](https://github.com/massyn/nvd-cve/actions/workflows/schedule.yml)

![nvd-cve-db](https://healthchecks.io/b/2/214fd590-c1d0-49b3-b692-ac0a1d5a56e9.svg)

An automated sync of the [NVD API](https://nvd.nist.gov/developers/vulnerabilities) into this repository as raw JSON files, one per CVE, under `database/<year>/<thousands>xxx/CVE-*.json`. For example, `CVE-2026-0293` is in `database/2026/0xxx/` and `CVE-2026-97861` is in `database/2026/97xxx/`.

The same repository builds [cve.massyn.net](https://cve.massyn.net) from that data.

All data comes directly from NVD and is public. If you need authoritative or up to date information, always check [nvd.nist.gov](https://nvd.nist.gov/) directly, this repo may lag behind.

## How it works

* `sync_database.py` / `nvd_client.py`, pulls changed CVEs from the NVD API into `database/`.
* Each run adds a row to `database/history.csv`: the time (UTC), total CVEs, new and updated.

* `process_database.py`, flattens `database/` (plus EPSS scores and the CISA KEV catalogue) into CVE summary and CPE match datasets in `dist/`, as numbered, gzip-compressed CSV pages (`<table>.<page>.csv.gz`), most recently modified CVEs first. A new page starts once a file reaches `--max-page-mb` (default 24 MiB), keeping every file under Cloudflare Pages' 25 MiB limit.
* `summarise.py`, reads those datasets once and writes the counts, chart data, sample rows and schema the site shows to `.cache/site_data.json`.
* `website.py`, renders that through the Jinja2 templates in `templates/` into the static site and `manifest.json` in `dist/`. CVE links open `cve.html?id=<CVE>`, where `static/cve.js` fetches the record from `database/` and renders it in the browser.

A GitHub Actions workflow (`.github/workflows/schedule.yml`) runs every two hours. It syncs, commits and pushes new data, then builds the site and publishes it to GitHub Pages ([cve.massyn.net](https://cve.massyn.net)), with a copy on Cloudflare Pages. A code push or a manual run always publishes; a scheduled run only publishes when the data changed. Absolute links use the `SITE_URL` environment variable (default `https://cve.massyn.net`).

## Running locally

```bash
pip install -r requirements.txt

python process_database.py --database-dir database
python summarise.py
python website.py
```

Output is written to `dist/`. Tests run with `python -m pytest`.
