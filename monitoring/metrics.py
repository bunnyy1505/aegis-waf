"""Prometheus text-format metrics exporter for AegisWAF (stdlib only)."""

from __future__ import annotations

from collections import deque
import threading
import time
from typing import Deque, Dict, Optional, Tuple

try:
    from fastapi.responses import PlainTextResponse
except ImportError:
    class PlainTextResponse:  # type: ignore[no-redef]
        """Minimal stdlib fallback when FastAPI is not installed."""

        def __init__(
            self,
            content: str = "",
            status_code: int = 200,
            headers: Optional[Dict[str, str]] = None,
            media_type: str = "text/plain; charset=utf-8",
        ) -> None:
            self.content = content
            self.body = content.encode("utf-8") if isinstance(content, str) else content
            self.status_code = status_code
            self.headers = dict(headers) if headers else {}
            self.media_type = media_type


def _escape_label_value(value: str) -> str:
    """Escape a Prometheus label value per the text exposition format spec."""
    return (
        str(value)
        .replace("\\", "\\\\")
        .replace("\n", "\\n")
        .replace('"', '\\"')
    )


def _format_number(value: int | float) -> str:
    """Format an integer or float cleanly for Prometheus text output."""
    if isinstance(value, bool):
        return "1" if value else "0"
    if isinstance(value, int):
        return str(value)
    if value == 0:
        return "0"
    if float(value).is_integer():
        return str(int(value))
    return f"{value:.6f}".rstrip("0").rstrip(".")


class FirewallMetrics:
    """Thread-safe Prometheus metrics registry and text-format exporter for AegisWAF."""

    REQUEST_ACTIONS: Tuple[str, ...] = ("BLOCK", "ALLOW", "CHALLENGE")
    THREAT_TYPES: Tuple[str, ...] = (
        "sqli",
        "xss",
        "prompt_injection",
        "rate_limit",
        "bot",
        "jwt",
        "honeypot",
        "anomaly",
    )
    LATENCY_BUCKETS: Tuple[int, ...] = (1, 5, 10, 25, 50, 100, 250, 500)

    def __init__(self, rps_window_seconds: float = 60.0) -> None:
        if rps_window_seconds <= 0:
            raise ValueError("rps_window_seconds must be positive")
        self._lock = threading.Lock()
        self._rps_window_seconds = float(rps_window_seconds)

        # Counters
        self._requests_total: Dict[str, int] = {
            action: 0 for action in self.REQUEST_ACTIONS
        }
        self._threats_total: Dict[str, int] = {
            threat_type: 0 for threat_type in self.THREAT_TYPES
        }
        self._agent_errors_total: Dict[str, int] = {}

        # Gauges
        self._active_blocked_ips: int = 0
        self._rate_limited_ips: int = 0
        self._rps_override: Optional[float] = None
        self._avg_latency_override: Optional[float] = None

        # Sliding window timestamps for automatic RPS calculation
        self._request_timestamps: Deque[float] = deque()

        # Histogram state for aegis_inspection_duration_ms
        self._latency_bucket_counts: Dict[int, int] = {
            bound: 0 for bound in self.LATENCY_BUCKETS
        }
        self._latency_count: int = 0
        self._latency_sum: float = 0.0

    def inc_requests(self, action: str, amount: int = 1) -> None:
        """Increment the request counter for the given WAF action."""
        if amount < 0:
            raise ValueError("Counter increment must be non-negative")
        normalized = action.strip().upper()
        key = normalized if normalized in self.REQUEST_ACTIONS else action
        now = time.monotonic()

        with self._lock:
            self._requests_total[key] = self._requests_total.get(key, 0) + amount
            self._rps_override = None
            for _ in range(amount):
                self._request_timestamps.append(now)
            self._prune_request_timestamps_locked(now)

    def inc_threat(self, type: str, amount: int = 1) -> None:
        """Increment the threat counter for the given threat category."""
        if amount < 0:
            raise ValueError("Counter increment must be non-negative")
        key = type.strip().lower() if type.strip().lower() in self.THREAT_TYPES else type
        with self._lock:
            self._threats_total[key] = self._threats_total.get(key, 0) + amount

    def inc_agent_error(self, agent: str, amount: int = 1) -> None:
        """Increment the error counter for the specified inspection agent."""
        if amount < 0:
            raise ValueError("Counter increment must be non-negative")
        with self._lock:
            self._agent_errors_total[agent] = (
                self._agent_errors_total.get(agent, 0) + amount
            )

    def record_latency(self, ms: float) -> None:
        """Record a single request inspection duration in milliseconds."""
        value = float(ms)
        if value < 0:
            raise ValueError("Latency must be non-negative")
        with self._lock:
            self._avg_latency_override = None
            self._latency_count += 1
            self._latency_sum += value
            for bound in self.LATENCY_BUCKETS:
                if value <= bound:
                    self._latency_bucket_counts[bound] += 1

    def set_blocked_ips(self, n: int) -> None:
        """Set the current count of actively blocked IPs."""
        if n < 0:
            raise ValueError("Blocked IP count must be non-negative")
        with self._lock:
            self._active_blocked_ips = int(n)

    def set_rate_limited_ips(self, n: int) -> None:
        """Set the current count of rate-limited IPs."""
        if n < 0:
            raise ValueError("Rate-limited IP count must be non-negative")
        with self._lock:
            self._rate_limited_ips = int(n)

    def set_requests_per_second(self, rps: float) -> None:
        """Explicitly set the requests-per-second gauge."""
        if rps < 0:
            raise ValueError("Requests per second must be non-negative")
        with self._lock:
            self._rps_override = float(rps)

    def set_avg_inspection_latency_ms(self, ms: float) -> None:
        """Explicitly set the average inspection latency gauge in milliseconds."""
        if ms < 0:
            raise ValueError("Average inspection latency must be non-negative")
        with self._lock:
            self._avg_latency_override = float(ms)

    def _prune_request_timestamps_locked(self, now: float) -> None:
        cutoff = now - self._rps_window_seconds
        while self._request_timestamps and self._request_timestamps[0] < cutoff:
            self._request_timestamps.popleft()

    def _compute_rps_locked(self) -> float:
        if self._rps_override is not None:
            return self._rps_override
        now = time.monotonic()
        self._prune_request_timestamps_locked(now)
        if not self._request_timestamps:
            return 0.0
        return len(self._request_timestamps) / self._rps_window_seconds

    def _compute_avg_latency_locked(self) -> float:
        if self._avg_latency_override is not None:
            return self._avg_latency_override
        if self._latency_count == 0:
            return 0.0
        return self._latency_sum / self._latency_count

    def render_text(self) -> str:
        """Render all metrics in Prometheus text exposition format (v0.0.4)."""
        with self._lock:
            requests_snapshot = dict(self._requests_total)
            threats_snapshot = dict(self._threats_total)
            agent_errors_snapshot = dict(self._agent_errors_total)
            active_blocked_ips = self._active_blocked_ips
            rate_limited_ips = self._rate_limited_ips
            requests_per_second = self._compute_rps_locked()
            avg_latency_ms = self._compute_avg_latency_locked()
            bucket_counts = dict(self._latency_bucket_counts)
            latency_count = self._latency_count
            latency_sum = self._latency_sum

        lines = [
            "# HELP aegis_requests_total Total HTTP requests processed by AegisWAF.",
            "# TYPE aegis_requests_total counter",
        ]
        for action, count in requests_snapshot.items():
            escaped = _escape_label_value(action)
            lines.append(f'aegis_requests_total{{action="{escaped}"}} {count}')

        lines.extend(
            [
                "# HELP aegis_threats_total Total threats detected by AegisWAF.",
                "# TYPE aegis_threats_total counter",
            ]
        )
        for threat_type, count in threats_snapshot.items():
            escaped = _escape_label_value(threat_type)
            lines.append(f'aegis_threats_total{{type="{escaped}"}} {count}')

        lines.extend(
            [
                "# HELP aegis_agent_errors_total Total errors encountered by inspection agents.",
                "# TYPE aegis_agent_errors_total counter",
            ]
        )
        for agent, count in agent_errors_snapshot.items():
            escaped = _escape_label_value(agent)
            lines.append(f'aegis_agent_errors_total{{agent="{escaped}"}} {count}')

        lines.extend(
            [
                "# HELP aegis_active_blocked_ips Current number of actively blocked IP addresses.",
                "# TYPE aegis_active_blocked_ips gauge",
                f"aegis_active_blocked_ips {active_blocked_ips}",
                "# HELP aegis_rate_limited_ips Current number of rate-limited IP addresses.",
                "# TYPE aegis_rate_limited_ips gauge",
                f"aegis_rate_limited_ips {rate_limited_ips}",
                "# HELP aegis_requests_per_second Current request rate per second.",
                "# TYPE aegis_requests_per_second gauge",
                f"aegis_requests_per_second {_format_number(requests_per_second)}",
                "# HELP aegis_avg_inspection_latency_ms Average request inspection latency in milliseconds.",
                "# TYPE aegis_avg_inspection_latency_ms gauge",
                f"aegis_avg_inspection_latency_ms {_format_number(avg_latency_ms)}",
                "# HELP aegis_inspection_duration_ms Request inspection duration histogram in milliseconds.",
                "# TYPE aegis_inspection_duration_ms histogram",
            ]
        )

        for bound in self.LATENCY_BUCKETS:
            lines.append(
                f'aegis_inspection_duration_ms_bucket{{le="{bound}"}} {bucket_counts[bound]}'
            )
        lines.append(
            f'aegis_inspection_duration_ms_bucket{{le="+Inf"}} {latency_count}'
        )
        lines.append(f"aegis_inspection_duration_ms_sum {_format_number(latency_sum)}")
        lines.append(f"aegis_inspection_duration_ms_count {latency_count}")

        return "\n".join(lines) + "\n"


metrics = FirewallMetrics()


def metrics_endpoint() -> PlainTextResponse:
    """FastAPI route handler exposing AegisWAF Prometheus metrics."""
    return PlainTextResponse(
        metrics.render_text(),
        media_type="text/plain; version=0.0.4",
    )
