from __future__ import annotations

import asyncio
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
import inspect
import json
import logging
from pathlib import Path
from typing import TYPE_CHECKING, Any, Awaitable, Callable, Dict, List, Optional, Set, Union

if TYPE_CHECKING:
    from dashboard.api import FirewallEvent, FirewallEventStore
else:
    try:
        from dashboard.api import FirewallEvent, FirewallEventStore
    except ImportError:
        FirewallEvent = Any  # type: ignore[misc, assignment]
        FirewallEventStore = Any  # type: ignore[misc, assignment]

logger = logging.getLogger("waf.reports.threat_reporter")

_SEVERITY_FALLBACK_SCORES: Dict[str, float] = {
    "critical": 0.95,
    "high": 0.75,
    "medium": 0.50,
    "low": 0.25,
}


@dataclass
class ThreatReport:
    """Aggregated web application firewall threat telemetry report."""

    generated_at: str
    period_hours: int
    total_requests: int
    blocked_count: int
    allowed_count: int
    challenge_count: int
    block_rate: float
    avg_threat_score: float
    top_blocked_ips: List[Dict[str, Any]] = field(default_factory=list)
    top_threat_types: Dict[str, int] = field(default_factory=dict)
    requests_by_hour: List[Dict[str, Any]] = field(default_factory=list)
    agent_effectiveness: Dict[str, int] = field(default_factory=dict)
    most_targeted_paths: List[Dict[str, Any]] = field(default_factory=list)
    severity_breakdown: Dict[str, int] = field(
        default_factory=lambda: {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
        }
    )


class ThreatReporter:
    """Aggregates FirewallEventStore events into structured threat reports."""

    def __init__(self, event_store: FirewallEventStore) -> None:
        self.event_store: FirewallEventStore = event_store

    async def _fetch_events(self) -> List[Any]:
        """Retrieve stored events from FirewallEventStore."""
        if hasattr(self.event_store, "get_events"):
            limit = getattr(self.event_store, "maxlen", 100000)
            try:
                result = self.event_store.get_events(limit=limit)
            except TypeError:
                result = self.event_store.get_events()
            if inspect.isawaitable(result):
                return list(await result)
            return list(result)

        raw_events = getattr(self.event_store, "_events", [])
        lock = getattr(self.event_store, "_lock", None)
        if lock is not None and hasattr(lock, "__aenter__"):
            async with lock:
                return list(raw_events)
        return list(raw_events)

    @staticmethod
    def _get_field(event: Any, *names: str, default: Any = None) -> Any:
        for name in names:
            if isinstance(event, dict):
                if name in event and event[name] is not None:
                    return event[name]
            elif hasattr(event, name):
                value = getattr(event, name)
                if value is not None:
                    return value
        return default

    @staticmethod
    def _parse_timestamp(raw_ts: Any) -> Optional[datetime]:
        if isinstance(raw_ts, datetime):
            return raw_ts if raw_ts.tzinfo is not None else raw_ts.replace(tzinfo=timezone.utc)
        if isinstance(raw_ts, str):
            normalized = raw_ts.strip()
            if normalized.endswith("Z"):
                normalized = f"{normalized[:-1]}+00:00"
            try:
                dt = datetime.fromisoformat(normalized)
                return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)
            except ValueError:
                return None
        return None

    @classmethod
    def _extract_threat_types(cls, event: Any) -> List[str]:
        seen: Set[str] = set()
        result: List[str] = []
        raw_single = cls._get_field(event, "threat_type")
        raw_multi = cls._get_field(event, "threat_types")

        candidates: List[Any] = []
        if isinstance(raw_multi, (list, tuple, set)):
            candidates.extend(raw_multi)
        elif isinstance(raw_multi, str):
            candidates.append(raw_multi)

        if isinstance(raw_single, (list, tuple, set)):
            candidates.extend(raw_single)
        elif isinstance(raw_single, str):
            candidates.append(raw_single)

        for item in candidates:
            name = str(item).strip()
            if name and name not in seen:
                seen.add(name)
                result.append(name)
        return result

    @classmethod
    def _extract_threat_score(
        cls,
        event: Any,
        action: str,
        threat_types: List[str],
        severity: str,
    ) -> float:
        direct_score = cls._get_field(event, "threat_score", "score")
        if isinstance(direct_score, (int, float)) and not isinstance(direct_score, bool):
            return float(direct_score)

        details = cls._get_field(event, "details", "metadata", default={})
        if isinstance(details, dict):
            nested_score = details.get("threat_score", details.get("score"))
            if isinstance(nested_score, (int, float)) and not isinstance(nested_score, bool):
                return float(nested_score)

        if action == "ALLOW" and not threat_types:
            return 0.0
        return _SEVERITY_FALLBACK_SCORES.get(severity, 0.0)

    async def generate_report(self, period_hours: int = 24) -> ThreatReport:
        """Aggregate stored firewall events over the trailing period_hours window."""
        if period_hours <= 0:
            raise ValueError("period_hours must be greater than 0")

        now = datetime.now(timezone.utc)
        cutoff = now - timedelta(hours=period_hours)
        events = await self._fetch_events()

        total_requests = 0
        blocked_count = 0
        allowed_count = 0
        challenge_count = 0
        threat_scores: List[float] = []

        ip_block_counts: Counter[str] = Counter()
        ip_threat_map: Dict[str, Set[str]] = defaultdict(set)
        threat_type_counts: Counter[str] = Counter()
        agent_block_counts: Counter[str] = Counter()
        path_total_counts: Counter[str] = Counter()
        path_block_counts: Counter[str] = Counter()
        hourly_totals: Counter[int] = Counter()
        hourly_blocked: Counter[int] = Counter()
        severity_breakdown: Dict[str, int] = {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
        }

        for ev in events:
            raw_ts = self._get_field(ev, "timestamp")
            parsed_ts = self._parse_timestamp(raw_ts)
            if raw_ts is not None and parsed_ts is not None and parsed_ts < cutoff:
                continue

            event_ts = (parsed_ts or now).astimezone(timezone.utc)
            total_requests += 1

            action = str(self._get_field(ev, "action", default="ALLOW")).upper().strip()
            client_ip = str(self._get_field(ev, "client_ip", "ip", default="unknown")).strip()
            request_path = str(
                self._get_field(ev, "request_path", "path", default="/")
            ).strip() or "/"
            target_agent = self._get_field(ev, "target_agent", "agent")
            severity = str(self._get_field(ev, "severity", default="low")).lower().strip()
            threat_types = self._extract_threat_types(ev)

            if severity in severity_breakdown:
                severity_breakdown[severity] += 1
            else:
                severity_breakdown["low"] += 1

            threat_scores.append(
                self._extract_threat_score(ev, action, threat_types, severity)
            )

            path_total_counts[request_path] += 1
            hourly_totals[event_ts.hour] += 1

            for threat in threat_types:
                threat_type_counts[threat] += 1

            if action in {"BLOCK", "BLOCKED", "DENY", "DROP"}:
                blocked_count += 1
                hourly_blocked[event_ts.hour] += 1
                path_block_counts[request_path] += 1
                ip_block_counts[client_ip] += 1
                ip_threat_map[client_ip].update(threat_types)
                agent_name = str(target_agent).strip() if target_agent else "unassigned"
                agent_block_counts[agent_name] += 1
            elif action in {"CHALLENGE", "CHALLENGED", "CAPTCHA", "VERIFY"}:
                challenge_count += 1
            else:
                allowed_count += 1

        block_rate = (
            round((blocked_count / total_requests) * 100.0, 2)
            if total_requests > 0
            else 0.0
        )
        avg_threat_score = (
            round(sum(threat_scores) / len(threat_scores), 4)
            if threat_scores
            else 0.0
        )

        top_blocked_ips: List[Dict[str, Any]] = [
            {
                "ip": ip,
                "count": count,
                "threat_types": sorted(ip_threat_map[ip]),
            }
            for ip, count in ip_block_counts.most_common(10)
        ]

        top_threat_types: Dict[str, int] = dict(threat_type_counts.most_common())
        agent_effectiveness: Dict[str, int] = dict(agent_block_counts.most_common())

        most_targeted_paths: List[Dict[str, Any]] = [
            {
                "path": path,
                "total": total,
                "blocked": path_block_counts[path],
            }
            for path, total in path_total_counts.most_common(10)
        ]

        requests_by_hour: List[Dict[str, Any]] = [
            {
                "hour": f"{hour:02d}:00",
                "total": hourly_totals[hour],
                "blocked": hourly_blocked[hour],
            }
            for hour in range(24)
        ]

        return ThreatReport(
            generated_at=now.isoformat().replace("+00:00", "Z"),
            period_hours=period_hours,
            total_requests=total_requests,
            blocked_count=blocked_count,
            allowed_count=allowed_count,
            challenge_count=challenge_count,
            block_rate=block_rate,
            avg_threat_score=avg_threat_score,
            top_blocked_ips=top_blocked_ips,
            top_threat_types=top_threat_types,
            requests_by_hour=requests_by_hour,
            agent_effectiveness=agent_effectiveness,
            most_targeted_paths=most_targeted_paths,
            severity_breakdown=severity_breakdown,
        )

    def to_json(self, report: ThreatReport) -> str:
        """Serialize a ThreatReport to compact JSON."""
        return json.dumps(
            asdict(report),
            separators=(",", ":"),
            ensure_ascii=False,
            default=str,
        )

    def to_markdown(self, report: ThreatReport) -> str:
        """Render a full Markdown threat report with tables, summary, and ASCII bar chart."""
        lines: List[str] = [
            "# Web Application Firewall Threat Report",
            "",
            f"- **Generated At:** `{report.generated_at}`",
            f"- **Reporting Period:** Last `{report.period_hours}` hour(s)",
            "",
            "## Summary",
            "",
            "| Metric | Value |",
            "| :--- | ---: |",
            f"| Total Requests | {report.total_requests:,} |",
            f"| Blocked Requests | {report.blocked_count:,} |",
            f"| Allowed Requests | {report.allowed_count:,} |",
            f"| Challenged Requests | {report.challenge_count:,} |",
            f"| Block Rate | {report.block_rate:.2f}% |",
            f"| Average Threat Score | {report.avg_threat_score:.4f} |",
            "",
            "## Severity Breakdown",
            "",
            "| Severity | Count | Share (%) |",
            "| :--- | ---: | ---: |",
        ]

        severity_total = sum(report.severity_breakdown.values())
        for level in ("critical", "high", "medium", "low"):
            count = report.severity_breakdown.get(level, 0)
            pct = (count / severity_total * 100.0) if severity_total > 0 else 0.0
            lines.append(f"| {level.capitalize()} | {count:,} | {pct:.1f}% |")

        lines.extend(
            [
                "",
                "## Top Threat Types",
                "",
                "| Rank | Threat Type | Count | Share (%) |",
                "| ---: | :--- | ---: | ---: |",
            ]
        )
        threat_total = sum(report.top_threat_types.values())
        if report.top_threat_types:
            for idx, (threat_type, count) in enumerate(report.top_threat_types.items(), start=1):
                pct = (count / threat_total * 100.0) if threat_total > 0 else 0.0
                lines.append(f"| {idx} | `{threat_type}` | {count:,} | {pct:.1f}% |")
        else:
            lines.append("| - | _None recorded_ | 0 | 0.0% |")

        lines.extend(
            [
                "",
                "## Top Blocked IPs",
                "",
                "| Rank | Client IP | Blocks | Threat Types |",
                "| ---: | :--- | ---: | :--- |",
            ]
        )
        if report.top_blocked_ips:
            for idx, entry in enumerate(report.top_blocked_ips, start=1):
                ip = entry.get("ip", "unknown")
                count = entry.get("count", 0)
                threats = entry.get("threat_types", [])
                threat_str = ", ".join(f"`{t}`" for t in threats) if threats else "_None_"
                lines.append(f"| {idx} | `{ip}` | {count:,} | {threat_str} |")
        else:
            lines.append("| - | _None recorded_ | 0 | _None_ |")

        lines.extend(
            [
                "",
                "## Agent Effectiveness",
                "",
                "| Agent | Blocks Attributed | Share of Blocks (%) |",
                "| :--- | ---: | ---: |",
            ]
        )
        agent_total = sum(report.agent_effectiveness.values())
        if report.agent_effectiveness:
            for agent, blocks in report.agent_effectiveness.items():
                pct = (blocks / agent_total * 100.0) if agent_total > 0 else 0.0
                lines.append(f"| `{agent}` | {blocks:,} | {pct:.1f}% |")
        else:
            lines.append("| _None recorded_ | 0 | 0.0% |")

        lines.extend(
            [
                "",
                "## Most Targeted Paths",
                "",
                "| Rank | Request Path | Total Requests | Blocked Requests | Block Rate (%) |",
                "| ---: | :--- | ---: | ---: | ---: |",
            ]
        )
        if report.most_targeted_paths:
            for idx, entry in enumerate(report.most_targeted_paths, start=1):
                path = entry.get("path", "/")
                total = entry.get("total", 0)
                blocked = entry.get("blocked", 0)
                rate = (blocked / total * 100.0) if total > 0 else 0.0
                lines.append(
                    f"| {idx} | `{path}` | {total:,} | {blocked:,} | {rate:.2f}% |"
                )
        else:
            lines.append("| - | _None recorded_ | 0 | 0 | 0.00% |")

        lines.extend(
            [
                "",
                "## Hourly Traffic",
                "",
                "| Hour (UTC) | Total | Blocked | Block Rate (%) |",
                "| :--- | ---: | ---: | ---: |",
            ]
        )
        for bucket in report.requests_by_hour:
            hour = bucket.get("hour", "00:00")
            total = bucket.get("total", 0)
            blocked = bucket.get("blocked", 0)
            rate = (blocked / total * 100.0) if total > 0 else 0.0
            lines.append(f"| `{hour}` | {total:,} | {blocked:,} | {rate:.2f}% |")

        lines.extend(
            [
                "",
                "## Hourly Traffic ASCII Bar Chart",
                "",
                "Legend: `#` = Blocked, `=` = Allowed/Challenged",
                "",
                "```text",
            ]
        )

        chart_width = 40
        max_total = max((int(b.get("total", 0)) for b in report.requests_by_hour), default=0)
        for bucket in report.requests_by_hour:
            hour = bucket.get("hour", "00:00")
            total = int(bucket.get("total", 0))
            blocked = min(int(bucket.get("blocked", 0)), total)
            if max_total > 0 and total > 0:
                total_len = max(1, round((total / max_total) * chart_width))
                blocked_len = round((blocked / total) * total_len)
                if blocked > 0 and blocked_len == 0:
                    blocked_len = 1
                other_len = max(0, total_len - blocked_len)
                bar = ("#" * blocked_len) + ("=" * other_len)
            else:
                bar = ""
            lines.append(f"{hour} | {bar:<40} (total={total}, blocked={blocked})")

        lines.append("```")
        return "\n".join(lines) + "\n"

    async def save_report(
        self,
        report: ThreatReport,
        directory: str = "./reports",
    ) -> Dict[str, str]:
        """Save report as report_YYYYMMDD_HH.json and report_YYYYMMDD_HH.md."""
        parsed_dt = self._parse_timestamp(report.generated_at) or datetime.now(timezone.utc)
        stem = parsed_dt.astimezone(timezone.utc).strftime("report_%Y%m%d_%H")

        target_dir = Path(directory)
        target_dir.mkdir(parents=True, exist_ok=True)

        json_path = target_dir / f"{stem}.json"
        md_path = target_dir / f"{stem}.md"

        json_payload = self.to_json(report)
        md_payload = self.to_markdown(report)

        def _write_files() -> None:
            json_path.write_text(json_payload, encoding="utf-8")
            md_path.write_text(md_payload, encoding="utf-8")

        await asyncio.to_thread(_write_files)
        logger.info("Saved threat report files: %s, %s", json_path, md_path)
        return {
            "json": str(json_path),
            "markdown": str(md_path),
        }


class ReportScheduler:
    """Periodically generates and saves threat reports every N hours using asyncio."""

    def __init__(
        self,
        reporter: ThreatReporter,
        interval_hours: float = 24.0,
        period_hours: Optional[int] = None,
        directory: str = "./reports",
        run_immediately: bool = False,
        on_report: Optional[Callable[[ThreatReport], Union[Awaitable[None], None]]] = None,
    ) -> None:
        if interval_hours <= 0:
            raise ValueError("interval_hours must be greater than 0")
        self.reporter: ThreatReporter = reporter
        self.interval_hours: float = float(interval_hours)
        self.period_hours: int = (
            period_hours if period_hours is not None else max(1, int(round(interval_hours)))
        )
        self.directory: str = directory
        self.run_immediately: bool = run_immediately
        self.on_report = on_report

        self._task: Optional[asyncio.Task[None]] = None
        self._running: bool = False

    @property
    def is_running(self) -> bool:
        """Return True while the background scheduler task is active."""
        return self._running and self._task is not None and not self._task.done()

    async def run_once(self) -> ThreatReport:
        """Generate and persist a single threat report."""
        report = await self.reporter.generate_report(period_hours=self.period_hours)
        await self.reporter.save_report(report, directory=self.directory)
        if self.on_report is not None:
            callback_result = self.on_report(report)
            if inspect.isawaitable(callback_result):
                await callback_result
        return report

    def start(self) -> asyncio.Task[None]:
        """Start the periodic report generation loop via asyncio.create_task."""
        if self.is_running and self._task is not None:
            return self._task
        self._running = True
        self._task = asyncio.create_task(self._loop())
        return self._task

    async def stop(self) -> None:
        """Stop the background scheduler task gracefully."""
        self._running = False
        if self._task is not None and not self._task.done():
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
        self._task = None

    async def _loop(self) -> None:
        interval_seconds = self.interval_hours * 3600.0
        if self.run_immediately:
            try:
                await self.run_once()
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception("Failed to generate initial scheduled threat report")

        while self._running:
            await asyncio.sleep(interval_seconds)
            if not self._running:
                break
            try:
                await self.run_once()
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception("Failed to generate scheduled threat report")

    async def __aenter__(self) -> ReportScheduler:
        self.start()
        return self

    async def __aexit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        await self.stop()
