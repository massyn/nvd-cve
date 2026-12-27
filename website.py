"""Render the static site and manifest.json from the output of summarise.py."""

import json
import logging
import os
import shutil

from dotenv import load_dotenv
from jinja2 import Environment, FileSystemLoader

from summarise import DBT_SCHEMA_PATH, SITE_DATA_PATH

load_dotenv()

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
logger = logging.getLogger(__name__)

TEMPLATE_DIR = "templates"
OUTPUT_DIR = "dist"
DBT_SCHEMA_FILENAME = "schema.yml"
MANIFEST_FILENAME = "manifest.json"
CVE_SCRIPT_PATH = "static/cve.js"
SITE_URL = os.getenv("SITE_URL", "https://cve.massyn.net").rstrip("/")

PAGES = {
    "home.html.j2": "index.html",
    "downloads.html.j2": "downloads.html",
    "schema_and_sample.html.j2": "schema.html",
    "manifest.html.j2": "manifest.html",
    "now_what.html.j2": "now-what.html",
    "cve.html.j2": "cve.html",
}


def build_file_manifest(site_data: dict) -> dict:
    """Return a self-describing manifest for cve_summary and cve_cpe.

    The top level holds only tables. Each table's entry carries when it was
    "generated_at", its total "rows", its own "schema" (field name -> {type,
    description}, from the dbt schema.yml) and "files" (csv -> every
    published URL, in page order, most recently modified CVEs first), so the
    manifest can be consumed without any other reference to this site.
    """
    tables = {
        "cve_summary": (site_data["summary_files"], site_data["schema"]),
        "cve_cpe": (site_data["cpe_files"], site_data["cve_cpe_schema"]),
    }

    return {
        table_name: {
            "generated_at": site_data["generated_at"],
            "rows": site_data["row_counts"][table_name],
            "schema": {
                field["column"]: {
                    "type": field["type"],
                    "description": field["description"],
                }
                for field in schema
            },
            "files": {"csv": [f"{SITE_URL}/{filename}" for filename in filenames]},
        }
        for table_name, (filenames, schema) in tables.items()
    }


def build_context(site_data: dict) -> dict:
    """Add everything that depends on SITE_URL or the templates to the site data."""
    return {
        **site_data,
        "chart_data_json": json.dumps(site_data["chart_data"]).replace("</", "<\\/"),
        "site_url": SITE_URL,
        "dbt_schema_filename": DBT_SCHEMA_FILENAME,
        "manifest_filename": MANIFEST_FILENAME,
        "manifest": build_file_manifest(site_data),
    }


def main(site_data_path: str = SITE_DATA_PATH, output_dir: str = OUTPUT_DIR) -> None:
    logger.info("Building website for %s from %s", SITE_URL, site_data_path)
    with open(site_data_path, encoding="utf-8") as f:
        context = build_context(json.load(f))

    os.makedirs(output_dir, exist_ok=True)
    shutil.copyfile(DBT_SCHEMA_PATH, os.path.join(output_dir, DBT_SCHEMA_FILENAME))
    logger.info("Copied %s to %s", DBT_SCHEMA_PATH, output_dir)

    shutil.copy(CVE_SCRIPT_PATH, output_dir)
    logger.info("Copied %s to %s", CVE_SCRIPT_PATH, output_dir)

    manifest_path = os.path.join(output_dir, MANIFEST_FILENAME)
    with open(manifest_path, "w", encoding="utf-8") as f:
        json.dump(context["manifest"], f, indent=2)
    logger.info("Wrote %s", manifest_path)

    env = Environment(loader=FileSystemLoader(TEMPLATE_DIR), autoescape=True)

    for template_name, output_name in PAGES.items():
        template = env.get_template(template_name)
        html = template.render(**context)
        output_path = os.path.join(output_dir, output_name)
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(html)
        logger.info("Wrote %s", output_path)


if __name__ == "__main__":
    main()
