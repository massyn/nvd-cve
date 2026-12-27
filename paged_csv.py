"""Size-capped, paged gzip CSV datasets: <prefix>.<page>.csv.gz, numbered from 1.

A table is split across as many pages as needed to keep every file under a
byte limit (Cloudflare Pages rejects files over 25 MiB). Rows are written in
the order given, so page 1 holds whatever the caller sorted first.
"""

import csv
import glob
import gzip
import io
import logging
import os
import re
from collections.abc import Iterable

from dotenv import load_dotenv

load_dotenv()

logger = logging.getLogger(__name__)

DEFAULT_MAX_PAGE_MB = 24.0


def page_paths(data_dir: str, prefix: str) -> list[str]:
    """Return every <prefix>.<page>.csv.gz path in data_dir, in page order (2 before 10)."""
    pattern = re.compile(rf"^{re.escape(prefix)}\.(\d+)\.csv\.gz$")
    pages = []
    for path in glob.glob(
        os.path.join(glob.escape(data_dir), f"{glob.escape(prefix)}.*.csv.gz")
    ):
        match = pattern.match(os.path.basename(path))
        if match:
            pages.append((int(match.group(1)), path))
    return [path for _, path in sorted(pages)]


def write_paged_csv(
    rows: Iterable[dict],
    output_dir: str,
    prefix: str,
    fieldnames: list[str],
    max_page_bytes: int,
) -> list[str]:
    """Write rows to <prefix>.1.csv.gz, <prefix>.2.csv.gz, ... and return the paths written.

    A new page starts once the current page's compressed size reaches
    max_page_bytes. The size is read from the underlying file, which lags
    the rows written by whatever the text, gzip and zlib buffers still hold
    (a few hundred KB at most), so leave that much headroom below any hard
    limit. Every page carries the header row, and page 1 is always written,
    even when there are no rows. Existing pages for the prefix are removed
    first, so a table that shrinks leaves no stale pages behind.
    """
    if max_page_bytes <= 0:
        raise ValueError(f"max_page_bytes must be positive, got {max_page_bytes}")

    for stale_path in page_paths(output_dir, prefix):
        os.remove(stale_path)

    paths: list[str] = []

    def open_page() -> tuple[io.BufferedWriter, io.TextIOWrapper, csv.DictWriter]:
        path = os.path.join(output_dir, f"{prefix}.{len(paths) + 1}.csv.gz")
        paths.append(path)
        # Held open across rows until the page fills; close_page closes it.
        raw = open(path, "wb")  # noqa: SIM115
        text = io.TextIOWrapper(
            gzip.GzipFile(fileobj=raw, mode="wb"), encoding="utf-8", newline=""
        )
        writer = csv.DictWriter(
            text, fieldnames=fieldnames, quoting=csv.QUOTE_NONNUMERIC
        )
        writer.writeheader()
        return raw, text, writer

    def close_page(
        raw: io.BufferedWriter, text: io.TextIOWrapper, row_count: int
    ) -> None:
        # Closing the text wrapper closes the GzipFile, which does not close raw.
        text.close()
        raw.close()
        logger.info(
            "Wrote %d rows (%d bytes) to %s",
            row_count,
            os.path.getsize(paths[-1]),
            paths[-1],
        )

    raw, text, writer = open_page()
    row_count = 0
    try:
        for row in rows:
            if row_count and raw.tell() >= max_page_bytes:
                close_page(raw, text, row_count)
                raw, text, writer = open_page()
                row_count = 0
            writer.writerow(row)
            row_count += 1
    finally:
        close_page(raw, text, row_count)

    return paths
