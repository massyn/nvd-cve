import csv
import gzip
import os
import secrets

import pytest
from dotenv import load_dotenv

from paged_csv import page_paths, write_paged_csv

load_dotenv()

FIELDNAMES = ["cve_id", "payload"]


def read_page(path: str) -> list[dict]:
    with gzip.open(path, "rt", newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def incompressible_rows(count: int) -> list[dict]:
    # Random hex defeats gzip, so compressed size tracks rows written.
    return [
        {"cve_id": f"CVE-2026-{i}", "payload": secrets.token_hex(512)}
        for i in range(count)
    ]


def test_splits_into_capped_pages_preserving_order(tmp_path):
    max_page_bytes = 256 * 1024
    rows = incompressible_rows(4000)  # roughly 2 MB compressed

    paths = write_paged_csv(rows, str(tmp_path), "t", FIELDNAMES, max_page_bytes)

    assert len(paths) > 1
    assert [os.path.basename(p) for p in paths] == [
        f"t.{n}.csv.gz" for n in range(1, len(paths) + 1)
    ]
    read_back = [row for path in paths for row in read_page(path)]
    assert read_back == rows
    for path in paths[:-1]:
        size = os.path.getsize(path)
        assert size >= max_page_bytes
        # Overshoot is bounded by buffering lag, not by the size of the data.
        assert size < max_page_bytes + 512 * 1024


def test_removes_stale_pages(tmp_path):
    for page in (1, 2, 9):
        (tmp_path / f"t.{page}.csv.gz").write_bytes(b"stale")
    (tmp_path / "other.1.csv.gz").write_bytes(b"keep")

    paths = write_paged_csv(
        incompressible_rows(3), str(tmp_path), "t", FIELDNAMES, 1024 * 1024
    )

    assert page_paths(str(tmp_path), "t") == paths == [str(tmp_path / "t.1.csv.gz")]
    assert (tmp_path / "other.1.csv.gz").read_bytes() == b"keep"


def test_no_rows_writes_header_only_first_page(tmp_path):
    paths = write_paged_csv([], str(tmp_path), "t", FIELDNAMES, 1024)

    assert paths == [str(tmp_path / "t.1.csv.gz")]
    with gzip.open(paths[0], "rt", encoding="utf-8") as f:
        assert f.read().strip() == '"cve_id","payload"'


def test_rejects_non_positive_limit(tmp_path):
    with pytest.raises(ValueError):
        write_paged_csv([], str(tmp_path), "t", FIELDNAMES, 0)


def test_page_paths_sorts_numerically_and_ignores_other_files(tmp_path):
    for name in (
        "t.10.csv.gz",
        "t.2.csv.gz",
        "t.1.csv.gz",
        "t_2024.csv.gz",
        "t.x.csv.gz",
        "tt.3.csv.gz",
    ):
        (tmp_path / name).write_bytes(b"")

    assert [os.path.basename(p) for p in page_paths(str(tmp_path), "t")] == [
        "t.1.csv.gz",
        "t.2.csv.gz",
        "t.10.csv.gz",
    ]
