"""Live PyPI registry monitor consuming PyPI RSS update feeds (`pypi.org/rss/updates.xml` & `packages.xml`)."""

from __future__ import annotations

import concurrent.futures
import json
import threading
import time
import xml.etree.ElementTree as ET
from dataclasses import replace
from datetime import UTC, datetime
from typing import Any, Callable

import httpx

from cli_guard.config import Settings
from cli_guard.core.advisories import AdvisoryClient
from cli_guard.core.cache import VerdictCache
from cli_guard.core.pipeline import SecurityPipeline
from cli_guard.ecosystems.npm.registry import RegistryError
from cli_guard.ecosystems.pypi.registry import PyPIRegistryClient, normalize_pypi_name
from cli_guard.ecosystems.pypi.resolver import PyPIAdapter
from cli_guard.ledger.github_sync import push_ledger_to_github, submit_openssf_pr
from cli_guard.ledger.store import FindingsLedgerStore
from cli_guard.llm.factory import create_provider
from cli_guard.models import FinalReport, PackageSpec, VerdictLabel
from cli_guard.monitor.npm_feed import (
    MonitorStats,
    TokenBucketRateLimiter,
    _is_routine_benign_bump,
)

PYPI_UPDATES_RSS = "https://pypi.org/rss/updates.xml"
PYPI_NEW_PACKAGES_RSS = "https://pypi.org/rss/packages.xml"


def parse_pypi_rss_xml(xml_text: str) -> list[tuple[str, str]]:
    """Parse PyPI RSS feed XML into deduplicated `(package_name, version)` pairs."""
    pairs: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return pairs

    for item in root.findall(".//item"):
        title = (item.findtext("title") or "").strip()
        link = (item.findtext("link") or "").strip()
        name = ""
        version = ""

        # Link format: https://pypi.org/project/<name>/<version>/ or /project/<name>/
        if "/project/" in link:
            tail = link.split("/project/", 1)[1].strip("/")
            parts = [p for p in tail.split("/") if p]
            if len(parts) >= 2:
                name, version = parts[0], parts[1]
            elif len(parts) == 1:
                name = parts[0]

        # Title format in updates.xml: "<name> <version>" (or "<name> added to PyPI")
        if (not name or not version) and title:
            if " added to PyPI" in title:
                name = name or title.split(" added to PyPI", 1)[0].strip()
            else:
                toks = title.split()
                if len(toks) >= 2:
                    name = name or toks[0]
                    version = version or toks[1]

        norm_name = normalize_pypi_name(name)
        if not norm_name:
            continue
        key = (norm_name, version)
        if key not in seen:
            seen.add(key)
            pairs.append(key)

    return pairs


class PyPIRssClient:
    """Fetches recently published releases and newly created packages from PyPI RSS feeds."""

    def __init__(
        self,
        *,
        updates_url: str = PYPI_UPDATES_RSS,
        packages_url: str = PYPI_NEW_PACKAGES_RSS,
        timeout: float = 20.0,
    ) -> None:
        self.updates_url = updates_url
        self.packages_url = packages_url
        self.timeout = timeout
        self.last_errors: list[str] = []

    def fetch_recent_releases(self, *, limit: int = 50) -> list[tuple[str, str]]:
        self.last_errors = []
        per_feed: list[list[tuple[str, str]]] = []
        with httpx.Client(timeout=self.timeout, follow_redirects=True) as client:
            for url in (self.packages_url, self.updates_url):
                feed_pairs: list[tuple[str, str]] = []
                try:
                    resp = client.get(url)
                    if resp.status_code != 200:
                        self.last_errors.append(f"RSS {url} returned HTTP {resp.status_code}")
                    else:
                        feed_pairs = parse_pypi_rss_xml(resp.text)
                except httpx.HTTPError as exc:
                    self.last_errors.append(f"RSS {url} error: {exc}")
                per_feed.append(feed_pairs)

        # Interleave packages.xml (brand-new packages) and updates.xml so neither truncates the other,
        # and drop `(name, "")` when `(name, non_empty_ver)` is already in the same batch.
        pkg_list, upd_list = per_feed[0], per_feed[1]
        versioned_names = {n for n, v in upd_list + pkg_list if v}
        combined: list[tuple[str, str]] = []
        seen: set[tuple[str, str]] = set()
        max_len = max(len(pkg_list), len(upd_list))
        for idx in range(max_len):
            for lst in (pkg_list, upd_list):
                if idx >= len(lst):
                    continue
                pair = lst[idx]
                if not pair[1] and pair[0] in versioned_names:
                    continue
                if pair not in seen:
                    seen.add(pair)
                    combined.append(pair)
                if len(combined) >= max(1, limit):
                    return combined
        return combined


class LivePyPIMonitor:
    """Polls live PyPI RSS feeds, runs Layer 0+1 on new releases, gates LLM calls, and stamps Bitcoin OTS."""

    def __init__(
        self,
        *,
        settings: Settings,
        min_llm_risk: int = 45,
        max_llm_rpm: int = 10,
        max_llm_daily: int = 200,
        triage_only: bool = False,
        workers: int = 8,
        stamp_bitcoin: bool = True,
        auto_upgrade_ots: bool = True,
        ots_upgrade_interval: float | None = None,
        auto_push_ledger: bool | None = None,
        auto_openssf_pr: bool | None = None,
        rss_client: PyPIRssClient | None = None,
        registry_client: PyPIRegistryClient | None = None,
    ) -> None:
        self.settings = settings
        self.min_llm_risk = min_llm_risk
        self.max_llm_daily = max(0, max_llm_daily)
        self.triage_only = triage_only
        self.workers = max(1, min(32, workers))
        self.stamp_bitcoin = stamp_bitcoin
        self.auto_upgrade_ots = auto_upgrade_ots
        self.ots_upgrade_interval = (
            ots_upgrade_interval
            if ots_upgrade_interval is not None
            else settings.ots_upgrade_interval_seconds
        )
        self.auto_push_ledger = (
            auto_push_ledger if auto_push_ledger is not None else settings.auto_push_ledger
        )
        self.auto_openssf_pr = (
            auto_openssf_pr if auto_openssf_pr is not None else settings.auto_openssf_pr
        )
        self._last_ots_upgrade_ts: float = 0.0
        self._daily_cap_warned_day: str = ""
        self._state_lock = threading.Lock()
        self._inflight: set[tuple[str, str]] = set()
        self._empty_ver_resolved: dict[str, tuple[str, float]] = {}

        self.cache = VerdictCache(settings.cache_db_path)
        self.advisories = AdvisoryClient(
            osv_api_url=settings.osv_api_url,
            cache=self.cache,
            timeout=min(15.0, settings.http_timeout_seconds),
        )
        self.registry = registry_client or PyPIRegistryClient(
            registry_url=settings.pypi_registry_url,
            timeout=settings.http_timeout_seconds,
            max_tarball_bytes=settings.max_tarball_bytes,
            max_extracted_bytes=settings.max_extracted_bytes,
            max_extracted_files=settings.max_extracted_files,
        )
        self.llm_provider = create_provider(settings)
        self.ledger = FindingsLedgerStore(settings.data_dir)
        self.rss_client = rss_client or PyPIRssClient()
        self.llm_limiter = TokenBucketRateLimiter(max_llm_rpm)
        self.log_path = settings.logs_dir / "monitor.jsonl"
        settings.logs_dir.mkdir(parents=True, exist_ok=True)

    def _log_event(
        self,
        level: str,
        message: str,
        *,
        extra: dict[str, Any] | None = None,
        on_event: Callable[[str], None] | None = None,
    ) -> None:
        entry = {
            "ts_utc": datetime.now(UTC).isoformat(),
            "ecosystem": "pypi",
            "level": level,
            "message": message,
            **(extra or {}),
        }
        try:
            with self.log_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry) + "\n")
        except OSError:
            pass
        if on_event:
            on_event(message)

    def _maybe_push_ledger(
        self, stats: MonitorStats, *, on_event: Callable[[str], None] | None = None
    ) -> None:
        if not (self.auto_push_ledger and self.settings.github_token and self.settings.ledger_repo):
            return
        try:
            sync_res = push_ledger_to_github(
                self.ledger,
                repo=self.settings.ledger_repo,
                token=self.settings.github_token,
                auto_create=True,
                settings=self.settings,
            )
            if sync_res.uploaded_files:
                stats.ledger_pushes += 1
                self._log_event(
                    "info",
                    f"[cyan]Ledger pushed[/cyan] to `{sync_res.repo}` ({len(sync_res.uploaded_files)} file(s)).",
                    on_event=on_event,
                )
        except Exception as exc:
            stats.errors += 1
            self._log_event("error", f"Ledger GitHub sync failed: {exc}", on_event=on_event)

    def _maybe_submit_openssf_pr(
        self,
        finding_id: str,
        report: FinalReport,
        stats: MonitorStats,
        *,
        on_event: Callable[[str], None] | None = None,
    ) -> None:
        if not (
            self.auto_openssf_pr
            and self.settings.github_token
            and report.verdict == VerdictLabel.MALICIOUS
        ):
            return
        try:
            pr_res = submit_openssf_pr(
                self.ledger,
                finding_id,
                token=self.settings.github_token,
                upstream_repo=self.settings.openssf_repo,
                fork_repo=self.settings.openssf_fork,
                dry_run=False,
            )
            stats.openssf_prs_opened += 1
            self._log_event(
                "alert",
                f"[bold magenta]OpenSSF PR opened:[/bold magenta] {pr_res.pr_url}",
                on_event=on_event,
            )
        except Exception as exc:
            stats.errors += 1
            self._log_event("error", f"OpenSSF PR submission failed: {exc}", on_event=on_event)

    def _process_release(
        self,
        pkg_name: str,
        ver: str,
        stats: MonitorStats,
        *,
        enable_llm: bool,
        on_event: Callable[[str], None] | None,
    ) -> FinalReport | None:
        pkg_name = normalize_pypi_name(pkg_name)
        if not pkg_name:
            return None

        # Check short-lived resolution cache for empty-version `packages.xml` entries
        effective_ver = ver
        if not effective_ver:
            with self._state_lock:
                cached_res = self._empty_ver_resolved.get(pkg_name)
                if cached_res and (time.monotonic() - cached_res[1]) < 300.0:
                    effective_ver = cached_res[0]

        if effective_ver and self.cache.has_scanned("pypi", pkg_name, effective_ver):
            return None

        inflight_key = (pkg_name, effective_ver)
        with self._state_lock:
            if inflight_key in self._inflight:
                return None
            self._inflight.add(inflight_key)

        try:
            return self._process_release_inner(
                pkg_name,
                ver,
                stats,
                enable_llm=enable_llm,
                on_event=on_event,
            )
        finally:
            with self._state_lock:
                self._inflight.discard(inflight_key)

    def _process_release_inner(
        self,
        pkg_name: str,
        ver: str,
        stats: MonitorStats,
        *,
        enable_llm: bool,
        on_event: Callable[[str], None] | None,
    ) -> FinalReport | None:

        worker_registry = PyPIRegistryClient(
            registry_url=self.settings.pypi_registry_url,
            timeout=self.settings.http_timeout_seconds,
            max_tarball_bytes=self.settings.max_tarball_bytes,
            max_extracted_bytes=self.settings.max_extracted_bytes,
            max_extracted_files=self.settings.max_extracted_files,
        )
        worker_adapter = PyPIAdapter(self.settings, registry=worker_registry)
        custom_settings = replace(
            self.settings,
            cooldown_hours=0.0,
            triage_risk_threshold=self.min_llm_risk,
            investigator_risk_threshold=max(self.min_llm_risk + 15, 60),
        )
        static_pipe = SecurityPipeline(
            settings=custom_settings,
            adapter=worker_adapter,
            cache=self.cache,
            advisories=self.advisories,
            llm_provider=None,
        )
        llm_pipe = SecurityPipeline(
            settings=custom_settings,
            adapter=worker_adapter,
            cache=self.cache,
            advisories=self.advisories,
            llm_provider=self.llm_provider if (enable_llm and self.llm_provider is not None) else None,
        )

        spec = PackageSpec(
            ecosystem="pypi",
            name=pkg_name,
            version=f"=={ver}" if ver else None,
            raw_spec=f"{pkg_name}=={ver}" if ver else pkg_name,
        )
        try:
            report = static_pipe.evaluate(
                spec,
                use_cache=True,
                write_cache=False,
                record_scan=False,
                enable_diff=True,
                enable_llm=False,
                scan_source="monitor",
            )
            if self.cache.has_scanned("pypi", report.name, report.version):
                return None

            if report.verdict == VerdictLabel.SUSPICIOUS and _is_routine_benign_bump(report, cache=self.cache):
                prev_ver = (
                    report.static_report.version_diff.previous_version
                    if report.static_report and report.static_report.version_diff
                    else "previous"
                )
                report = report.model_copy(
                    update={
                        "verdict": VerdictLabel.BENIGN,
                        "summary": f"Routine PyPI update from {prev_ver} with no new risky capabilities or build-hook changes.",
                    }
                )

            needs_llm = (
                enable_llm
                and self.llm_provider is not None
                and not report.from_cache
                and report.llm_verdict is None
                and report.verdict != VerdictLabel.BENIGN
                and not (report.static_report and report.static_report.deterministic_block)
                and report.risk_score >= self.min_llm_risk
            )
            rate_limited = False
            daily_capped = False
            if needs_llm:
                day_utc = datetime.now(UTC).strftime("%Y-%m-%d")
                if not self.llm_limiter.allow():
                    rate_limited = True
                    with self._state_lock:
                        stats.llm_skipped_rate_limit += 1
                else:
                    allowed_daily, _ = self.cache.try_consume_daily_llm_budget(
                        day_utc, self.max_llm_daily
                    )
                    if allowed_daily:
                        with self._state_lock:
                            stats.llm_escalations += 1
                        pre_static = (
                            (report.static_report, static_pipe.last_archive)
                            if report.static_report is not None and static_pipe.last_archive is not None
                            else None
                        )
                        report = llm_pipe.evaluate(
                            spec,
                            use_cache=False,
                            write_cache=True,
                            record_scan=False,
                            enable_diff=True,
                            enable_llm=True,
                            triage_only=self.triage_only,
                            precomputed_static=pre_static,
                            scan_source="monitor",
                        )
                    else:
                        daily_capped = True
                        with self._state_lock:
                            stats.llm_skipped_daily_cap += 1
                            if self._daily_cap_warned_day != day_utc:
                                self._daily_cap_warned_day = day_utc
                                self._log_event(
                                    "warning",
                                    f"[yellow]Daily LLM cap ({self.max_llm_daily}/day) reached for {day_utc}; continuing Layer 0+1 static scan only.[/yellow]",
                                    on_event=on_event,
                                )
            elif not report.from_cache:
                self.cache.put(report)

            if not ver and report.version:
                with self._state_lock:
                    self._empty_ver_resolved[pkg_name] = (report.version, time.monotonic())

            # Atomic double-check inside lock so concurrent RSS entries don't record twice
            with self._state_lock:
                if self.cache.has_scanned("pypi", report.name, report.version):
                    return None

            finding_id = ""
            saved: dict[str, Any] | None = None
            if report.verdict in {VerdictLabel.MALICIOUS, VerdictLabel.SUSPICIOUS}:
                saved = self.ledger.record_finding(
                    report,
                    scan_source="monitor",
                    stamp_bitcoin=self.stamp_bitcoin,
                )
                finding_id = saved["finding_id"]

            with self._state_lock:
                stats.new_versions_scanned += 1
                if report.verdict == VerdictLabel.MALICIOUS:
                    stats.malicious_count += 1
                elif report.verdict == VerdictLabel.SUSPICIOUS:
                    stats.suspicious_count += 1
                else:
                    stats.benign_count += 1

                if saved is not None:
                    stats.findings_recorded.append(
                        {
                            "finding_id": finding_id,
                            "package": f"{report.name}=={report.version}",
                            "verdict": report.verdict.value,
                            "risk_score": report.risk_score,
                            "commitment_sha256": saved["commitment_sha256"],
                            "ots_status": saved["ots_status"],
                        }
                    )
                    cap_note = (
                        ", static-only: daily LLM cap"
                        if daily_capped
                        else (", static-only: RPM cap" if rate_limited else "")
                    )
                    self._log_event(
                        "alert" if report.verdict == VerdictLabel.MALICIOUS else "warning",
                        f"FLAGGED {report.verdict.value.upper()} [pypi] "
                        f"{report.name}=={report.version} (risk={report.risk_score}{cap_note}) -> "
                        f"commit={saved['commitment_sha256'][:12]}... ots={saved['ots_status']}",
                        extra={
                            "finding_id": finding_id,
                            "package": f"{report.name}=={report.version}",
                            "verdict": report.verdict.value,
                            "risk_score": report.risk_score,
                            "ots_status": saved["ots_status"],
                        },
                        on_event=on_event,
                    )

                self.cache.record_scan(
                    ecosystem="pypi",
                    name=report.name,
                    version=report.version,
                    integrity=report.integrity,
                    published_at=(
                        report.static_report.metadata.published_at.isoformat()
                        if report.static_report and report.static_report.metadata.published_at
                        else ""
                    ),
                    scanned_at=datetime.now(UTC).isoformat(),
                    scan_source="monitor",
                    verdict=report.verdict.value,
                    risk_score=report.risk_score,
                    layers_run=report.layers_run,
                    summary=report.summary,
                    finding_id=finding_id,
                )
            if saved is not None:
                self._maybe_submit_openssf_pr(finding_id, report, stats, on_event=on_event)
            return report
        except RegistryError as exc:
            with self._state_lock:
                if getattr(exc, "permanent", False):
                    stats.skipped_count += 1
                    if ver:
                        self.cache.record_scan(
                            ecosystem="pypi",
                            name=pkg_name,
                            version=ver,
                            integrity="",
                            published_at="",
                            scanned_at=datetime.now(UTC).isoformat(),
                            scan_source="monitor",
                            verdict="skipped",
                            risk_score=0,
                            layers_run=[],
                            summary=str(exc)[:300],
                        )
                else:
                    stats.errors += 1
                    self._log_event("error", f"Transient PyPI error for {pkg_name}=={ver}: {exc}", on_event=on_event)
            return None
        except Exception as exc:
            with self._state_lock:
                stats.errors += 1
                self._log_event("error", f"PyPI scan failed for {pkg_name}=={ver}: {exc}", on_event=on_event)
            return None

    def poll_once(
        self,
        stats: MonitorStats,
        *,
        batch_limit: int = 50,
        enable_llm: bool = True,
        on_event: Callable[[str], None] | None = None,
    ) -> list[FinalReport]:
        """Poll PyPI RSS feeds and scan newly published versions concurrently."""
        releases = self.rss_client.fetch_recent_releases(limit=batch_limit)
        for rss_err in getattr(self.rss_client, "last_errors", []):
            with self._state_lock:
                stats.errors += 1
                self._log_event("error", rss_err, on_event=on_event)
        stats.batches_polled += 1
        stats.changes_seen += len(releases)
        stats.last_seq = datetime.now(UTC).strftime("rss-%Y%m%dT%H%M%SZ")

        before_findings = len(stats.findings_recorded)
        reports: list[FinalReport] = []
        if releases:
            worker_count = min(self.workers, len(releases))
            if worker_count == 1:
                for name, ver in releases:
                    rep = self._process_release(name, ver, stats, enable_llm=enable_llm, on_event=on_event)
                    if rep is not None:
                        reports.append(rep)
            else:
                with concurrent.futures.ThreadPoolExecutor(max_workers=worker_count) as pool:
                    futures = [
                        pool.submit(
                            self._process_release,
                            name,
                            ver,
                            stats,
                            enable_llm=enable_llm,
                            on_event=on_event,
                        )
                        for name, ver in releases
                    ]
                    for fut in concurrent.futures.as_completed(futures):
                        try:
                            rep = fut.result()
                            if rep is not None:
                                reports.append(rep)
                        except Exception as exc:
                            with self._state_lock:
                                stats.errors += 1
                                self._log_event("error", f"PyPI monitor worker error: {exc}", on_event=on_event)

        if len(stats.findings_recorded) > before_findings:
            self._maybe_push_ledger(stats, on_event=on_event)

        if self.auto_upgrade_ots:
            now = time.monotonic()
            if self._last_ots_upgrade_ts == 0 or (now - self._last_ots_upgrade_ts) >= self.ots_upgrade_interval:
                self._last_ots_upgrade_ts = now
                try:
                    statuses = self.ledger.upgrade_all_ots(verify_bitcoin_header=True)
                    confirmed = [s for s in statuses if s.state == "confirmed"]
                    if confirmed:
                        stats.ots_upgraded_count = len(confirmed)
                        self._maybe_push_ledger(stats, on_event=on_event)
                except Exception as exc:
                    stats.errors += 1
                    self._log_event("error", f"OTS upgrade failed: {exc}", on_event=on_event)

        return reports
