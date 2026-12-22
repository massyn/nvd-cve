"""Client for fetching CVE data from the NVD API and caching it locally."""

import csv
import http.client
import json
import logging
import os
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Iterator
from datetime import datetime, timedelta, timezone

logger = logging.getLogger(__name__)

NVD_BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# NVD caps lastModStartDate/lastModEndDate spans at 120 days per request.
MAX_MOD_DATE_SPAN_DAYS = 120

# NVD returns up to this many results per page.
RESULTS_PER_PAGE = 2000

# Transient failures worth retrying instead of crashing the whole run.
# 520 (unknown origin error), 522 (connection timed out) and 524 (origin
# timeout) are Cloudflare-specific codes NVD's front end emits under load.
RETRYABLE_HTTP_CODES = {500, 502, 503, 504, 520, 522, 524}
MAX_TRANSIENT_RETRIES = 10
TRANSIENT_BACKOFF_BASE_SECONDS = 5
TRANSIENT_BACKOFF_MAX_SECONDS = 300

RATE_LIMIT_WINDOW_SECONDS = 30.0

# Without a timeout a stalled connection hangs the job until GitHub Actions
# kills it, instead of failing fast and being retried.
DEFAULT_REQUEST_TIMEOUT_SECONDS = 60.0

# Transport failures worth retrying: connection errors and timeouts, the
# connection dropping mid-body (http.client.IncompleteRead and other
# HTTPException subclasses), or a body truncated cleanly enough that only
# JSON/UTF-8 decoding notices.
RETRYABLE_TRANSPORT_ERRORS = (
    urllib.error.URLError,
    http.client.HTTPException,
    json.JSONDecodeError,
    UnicodeDecodeError,
    TimeoutError,
    ConnectionError,
)


class EtaTracker:
    """Thread-safe helper that estimates time remaining across a batch of work.

    Used by scripts that download CVEs one by one, concurrently, so they all
    report progress the same way.
    """

    def __init__(self, total: int):
        self.total = total
        self._start_time = time.monotonic()
        self._completed = 0
        self._lock = threading.Lock()

    def suffix(self) -> str:
        """Return an ", ETA: ..." string based on completions so far, then
        record this call as one more completion.

        Must be called once per item, right before that item's own log line
        is emitted, so the returned ETA reflects throughput up to (but not
        including) the item currently being reported.
        """
        with self._lock:
            done = self._completed
            self._completed += 1

        if done < 1:
            return ""

        elapsed_hours = (time.monotonic() - self._start_time) / 3600
        eta_hours = elapsed_hours / done * (self.total - done)
        if eta_hours < 1 / 60:
            return f", ETA: {eta_hours * 3600:.0f} second(s)"
        if eta_hours < 1:
            return f", ETA: {eta_hours * 60:.1f} minute(s)"
        return f", ETA: {eta_hours:.1f} hour(s)"


class NVDClient:
    """Talks to the NVD REST API and maintains a local JSON cache of CVEs.

    CVEs are stored as database/{year}/{thousands}xxx/{CVE-ID}.json, with a
    meta.json tracking the last successful sync timestamp.
    """

    def __init__(
        self,
        db_dir: str = "database",
        api_key: str | None = None,
        request_timeout: float | None = None,
    ):
        self.db_dir = db_dir
        self.meta_path = os.path.join(db_dir, "meta.json")
        self.history_path = os.path.join(db_dir, "history.csv")
        self.api_key = (api_key or os.environ.get("NVD_API_KEY") or "").strip() or None
        # NVD rate limits: 5 requests / 30s without an API key, 50 requests / 30s with one.
        self.rate_limit_requests = 50 if self.api_key else 5
        self.request_timeout = request_timeout or float(
            os.environ.get("NVD_REQUEST_TIMEOUT", DEFAULT_REQUEST_TIMEOUT_SECONDS)
        )
        self._request_timestamps: list[float] = []
        self._throttle_lock = threading.Lock()

    # -- local cache helpers -------------------------------------------------

    @staticmethod
    def cve_year(cve_id: str) -> str:
        return cve_id.split("-")[1]

    @staticmethod
    def cve_bucket(cve_id: str) -> str:
        """Return the thousands folder for a CVE, e.g. CVE-2026-1023 is in 1xxx."""
        return f"{int(cve_id.split('-')[2]) // 1000}xxx"

    def cve_path(self, cve_id: str) -> str:
        return os.path.join(
            self.db_dir, self.cve_year(cve_id), self.cve_bucket(cve_id), f"{cve_id}.json"
        )

    def migrate_layout(self) -> None:
        """Move CVEs cached in an older layout (directly under db_dir, or
        directly under db_dir/{year}) into db_dir/{year}/{thousands}xxx/."""
        if not os.path.isdir(self.db_dir):
            return

        folders = [self.db_dir] + [
            entry.path for entry in os.scandir(self.db_dir) if entry.is_dir()
        ]
        moved = 0
        for folder in folders:
            for filename in os.listdir(folder):
                if not (filename.startswith("CVE-") and filename.endswith(".json")):
                    continue
                new_path = self.cve_path(filename[: -len(".json")])
                os.makedirs(os.path.dirname(new_path), exist_ok=True)
                os.replace(os.path.join(folder, filename), new_path)
                moved += 1

        if moved:
            logger.info("Migrated %d CVE file(s) into thousands subfolders", moved)

    def cached_last_modified(self, cve_id: str) -> datetime | None:
        """Return the lastModified timestamp of the cached CVE, or None if not cached."""
        path = self.cve_path(cve_id)
        if not os.path.exists(path):
            return None
        with open(path, "r", encoding="utf-8") as f:
            return self.last_modified(json.load(f))

    @staticmethod
    def last_modified(cve_record: dict) -> datetime:
        """Return an NVD CVE record's lastModified timestamp.

        NVD's lastModified field carries no UTC offset; it is treated as UTC.
        """
        return datetime.fromisoformat(cve_record["cve"]["lastModified"]).replace(
            tzinfo=timezone.utc
        )

    def load_meta(self) -> dict:
        if os.path.exists(self.meta_path):
            with open(self.meta_path, "r", encoding="utf-8") as f:
                return json.load(f)
        return {}

    def save_meta(self, meta: dict) -> None:
        os.makedirs(self.db_dir, exist_ok=True)
        with open(self.meta_path, "w", encoding="utf-8", newline="\n") as f:
            json.dump(meta, f, indent=2)

    def count_cves(self) -> int:
        return sum(
            filename.startswith("CVE-") and filename.endswith(".json")
            for _root, _dirs, files in os.walk(self.db_dir)
            for filename in files
        )

    def append_history(self, new: int, updated: int) -> None:
        """Add this run's counts to history.csv, creating it with a header if needed.

        The datetime column is in UTC.
        """
        os.makedirs(self.db_dir, exist_ok=True)
        is_new_file = not os.path.exists(self.history_path)
        with open(self.history_path, "a", encoding="utf-8", newline="") as f:
            writer = csv.writer(f, lineterminator="\n")
            if is_new_file:
                writer.writerow(["datetime", "total", "new", "updated"])
            now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
            writer.writerow([now, self.count_cves(), new, updated])

    # -- NVD API access -------------------------------------------------------

    def _throttle(self) -> None:
        """Block until a request slot is free, then reserve one.

        Thread-safe so multiple worker threads can share the same 50-req/30s
        (or 5-req/30s) NVD budget: the shared timestamp list is only mutated
        under the lock, but any wait happens outside it so other threads can
        still check in while this one sleeps.
        """
        while True:
            with self._throttle_lock:
                now = time.monotonic()
                timestamps = self._request_timestamps
                while timestamps and now - timestamps[0] > RATE_LIMIT_WINDOW_SECONDS:
                    timestamps.pop(0)
                if len(timestamps) < self.rate_limit_requests:
                    timestamps.append(now)
                    return
                sleep_for = RATE_LIMIT_WINDOW_SECONDS - (now - timestamps[0])
                logger.debug(
                    "Rate limit reached (%d requests in the last %.0fs), sleeping %.1fs",
                    len(timestamps), RATE_LIMIT_WINDOW_SECONDS, sleep_for,
                )
            if sleep_for > 0:
                time.sleep(sleep_for)

    def _nvd_get(self, params: dict[str, str]) -> dict:
        url = f"{NVD_BASE_URL}?{urllib.parse.urlencode(params)}"
        headers = {"apiKey": self.api_key} if self.api_key else {}

        logger.debug("Requesting %s", url)
        transient_attempt = 0
        while True:
            self._throttle()
            request = urllib.request.Request(url, headers=headers)
            try:
                with urllib.request.urlopen(request, timeout=self.request_timeout) as response:
                    return json.loads(response.read().decode("utf-8"))
            except urllib.error.HTTPError as exc:
                if exc.code == 429:
                    retry_after = int(exc.headers.get("Retry-After", RATE_LIMIT_WINDOW_SECONDS))
                    logger.warning("Hit NVD rate limit (429), waiting %ds", retry_after)
                    time.sleep(retry_after)
                    continue
                if exc.code in RETRYABLE_HTTP_CODES:
                    transient_attempt += 1
                    if transient_attempt > MAX_TRANSIENT_RETRIES:
                        logger.error(
                            "Giving up after %d retries on HTTP %d for %s",
                            MAX_TRANSIENT_RETRIES, exc.code, url,
                        )
                        raise
                    backoff = min(
                        TRANSIENT_BACKOFF_BASE_SECONDS * 2 ** (transient_attempt - 1),
                        TRANSIENT_BACKOFF_MAX_SECONDS,
                    )
                    logger.warning(
                        "NVD returned HTTP %d (attempt %d/%d), retrying in %ds",
                        exc.code, transient_attempt, MAX_TRANSIENT_RETRIES, backoff,
                    )
                    time.sleep(backoff)
                    continue
                raise
            except RETRYABLE_TRANSPORT_ERRORS as exc:
                transient_attempt += 1
                if transient_attempt > MAX_TRANSIENT_RETRIES:
                    logger.error(
                        "Giving up after %d retries on connection error for %s: %s",
                        MAX_TRANSIENT_RETRIES, url, exc,
                    )
                    raise
                backoff = min(
                    TRANSIENT_BACKOFF_BASE_SECONDS * 2 ** (transient_attempt - 1),
                    TRANSIENT_BACKOFF_MAX_SECONDS,
                )
                logger.warning(
                    "Connection error (attempt %d/%d): %r, retrying in %ds",
                    transient_attempt, MAX_TRANSIENT_RETRIES, exc, backoff,
                )
                time.sleep(backoff)

    def iter_changed_cves(
        self, last_mod_start: datetime, last_mod_end: datetime
    ) -> Iterator[dict]:
        """Yield full CVE records modified/published in the given window, handling
        pagination and NVD's 120-day max span by splitting into smaller chunks.

        The change query already returns complete records, so callers can save
        them directly instead of re-fetching each CVE by ID.
        """
        chunk_start = last_mod_start

        while chunk_start < last_mod_end:
            chunk_end = min(chunk_start + timedelta(days=MAX_MOD_DATE_SPAN_DAYS), last_mod_end)
            yield from self._iter_changed_cves_for_span(chunk_start, chunk_end)
            chunk_start = chunk_end

    def _iter_changed_cves_for_span(self, start: datetime, end: datetime) -> Iterator[dict]:
        logger.info("Querying changes between %s and %s", start, end)
        start_index = 0

        while True:
            params = {
                "lastModStartDate": start.isoformat(),
                "lastModEndDate": end.isoformat(),
                "resultsPerPage": str(RESULTS_PER_PAGE),
                "startIndex": str(start_index),
            }
            data = self._nvd_get(params)
            vulnerabilities = data.get("vulnerabilities", [])

            total_results = data.get("totalResults", 0)
            start_index += len(vulnerabilities)
            logger.info(
                "  page fetched: %d/%d results so far for this span",
                start_index, total_results,
            )
            yield from (v for v in vulnerabilities if "cve" in v)
            if start_index >= total_results or not vulnerabilities:
                break

    def save_cve(self, cve_record: dict) -> bool:
        """Write an NVD CVE record to the database folder; return True if it is new."""
        path = self.cve_path(cve_record["cve"]["id"])
        is_new = not os.path.exists(path)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            json.dump(cve_record, f, indent=2)
        return is_new

    def get_cve(
        self,
        cve_id: str,
        position: int | None = None,
        total: int | None = None,
        skip_if_exists: bool = False,
        log_suffix: str = "",
    ) -> dict | None:
        """Fetch a single CVE from NVD and save it to the database folder.

        If skip_if_exists is True, the file is checked right before the network
        call (not just when the caller built its worklist) so a second process
        downloading concurrently doesn't re-fetch a CVE that just landed.
        """
        if skip_if_exists and os.path.exists(self.cve_path(cve_id)):
            logger.info("Skipping %s, already cached by another process", cve_id)
            return None

        data = self._nvd_get({"cveId": cve_id})
        vulnerabilities = data.get("vulnerabilities", [])
        if not vulnerabilities:
            raise ValueError(f"NVD returned no data for {cve_id}")

        cve_record = vulnerabilities[0]
        is_new = self.save_cve(cve_record)

        status = "new" if is_new else "overwrite"
        if position is not None and total is not None:
            logger.info("%d / %d: %s (%s)%s", position, total, cve_id, status, log_suffix)
        else:
            logger.info("%s (%s)%s", cve_id, status, log_suffix)
        return cve_record
