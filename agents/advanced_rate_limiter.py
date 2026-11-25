from __future__ import annotations

import asyncio
import math
import re
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Any, Deque, Dict, List, Optional, Tuple


@dataclass(frozen=True)
class RateLimitConfig:
    """Configuration parameters for the 6-dimensional WAF rate limiter."""

    per_ip_global_limit: int = 120
    per_ip_global_window: float = 60.0
    per_ip_path_limit: int = 30
    per_ip_path_window: float = 60.0
    per_ua_limit: int = 300
    per_ua_window: float = 60.0
    global_limit: int = 5000
    global_window: float = 10.0
    burst_limit: int = 15
    burst_window: float = 2.0
    burst_score: float = 0.95
    slow_drip_min_consecutive: int = 30
    slow_drip_target_interval: float = 1.0
    slow_drip_tolerance: float = 0.1
    slow_drip_window: float = 120.0
    slow_drip_score: float = 0.7
    adaptive_threat_threshold: float = 0.5


class SlidingWindowCounter:
    """Async-safe sliding-window counter backed by a deque of timestamps and an asyncio.Lock."""

    def __init__(self, window_seconds: float, max_requests: int) -> None:
        self.window_seconds: float = window_seconds
        self.max_requests: int = max_requests
        self.timestamps: Deque[float] = deque()
        self.lock: asyncio.Lock = asyncio.Lock()

    def _prune_locked(self, now: float) -> None:
        cutoff = now - self.window_seconds
        while self.timestamps and self.timestamps[0] <= cutoff:
            self.timestamps.popleft()

    async def record(
        self,
        now: float,
        limit_override: Optional[int] = None,
    ) -> Tuple[int, bool, int]:
        """Record a request timestamp and return (count, exceeded, retry_after_seconds)."""
        effective_limit = self.max_requests if limit_override is None else max(1, limit_override)
        async with self.lock:
            self._prune_locked(now)
            self.timestamps.append(now)
            count = len(self.timestamps)
            if count <= effective_limit:
                return count, False, 0

            expire_index = max(0, count - effective_limit - 1)
            wait_seconds = (self.timestamps[expire_index] + self.window_seconds) - now
            retry_after = max(1, math.ceil(wait_seconds))
            return count, True, retry_after

    async def record_and_detect_slow_drip(
        self,
        now: float,
        min_consecutive: int,
        target_interval: float = 1.0,
        tolerance: float = 0.1,
    ) -> Tuple[int, bool, int]:
        """Record a timestamp and detect steady 1 req/s (+/- tolerance) consecutive streaks."""
        async with self.lock:
            self._prune_locked(now)
            self.timestamps.append(now)

            consecutive = 1
            for idx in range(len(self.timestamps) - 1, 0, -1):
                interval = self.timestamps[idx] - self.timestamps[idx - 1]
                if abs(interval - target_interval) <= tolerance + 1e-9:
                    consecutive += 1
                else:
                    break

            detected = consecutive > min_consecutive
            retry_after = 2 if detected else 0
            return consecutive, detected, retry_after

    async def current_count(self) -> int:
        """Return the current number of stored timestamps without mutating the window."""
        async with self.lock:
            return len(self.timestamps)

    async def active_count(self, now: float) -> int:
        """Prune timestamps older than the window relative to now and return active count."""
        async with self.lock:
            self._prune_locked(now)
            return len(self.timestamps)


class AdvancedRateLimiterAgent:
    """Multi-dimensional sliding-window rate limiter for a web application firewall."""

    _KNOWN_BOTS: Tuple[str, ...] = (
        "googlebot",
        "bingbot",
        "slurp",
        "duckduckbot",
        "baiduspider",
        "yandexbot",
        "ahrefsbot",
        "semrushbot",
        "gptbot",
        "claudebot",
        "bytespider",
    )

    _KNOWN_CLIENTS: Tuple[str, ...] = (
        "python-requests",
        "httpx",
        "aiohttp",
        "urllib",
        "curl",
        "wget",
        "postmanruntime",
        "insomnia",
        "go-http-client",
        "okhttp",
        "axios",
        "node-fetch",
        "scrapy",
        "java/",
    )

    def __init__(self, config: Optional[RateLimitConfig] = None) -> None:
        self.config: RateLimitConfig = config or RateLimitConfig()
        self._dimension_scores: Dict[str, float] = {
            "per_ip_global": 0.85,
            "per_ip_path": 0.85,
            "per_ua": 0.8,
            "global": 0.8,
            "burst": self.config.burst_score,
            "slow_drip": self.config.slow_drip_score,
        }

        self._ip_counters: Dict[str, SlidingWindowCounter] = {}
        self._ip_path_counters: Dict[Tuple[str, str], SlidingWindowCounter] = {}
        self._ua_counters: Dict[str, SlidingWindowCounter] = {}
        self._global_counter: SlidingWindowCounter = SlidingWindowCounter(
            window_seconds=self.config.global_window,
            max_requests=self.config.global_limit,
        )
        self._burst_counters: Dict[str, SlidingWindowCounter] = {}
        self._slow_drip_counters: Dict[str, SlidingWindowCounter] = {}

        self._external_threat_scores: Dict[str, float] = {}
        self._ip_request_counts: Dict[str, int] = defaultdict(int)
        self._ip_block_counts: Dict[str, int] = defaultdict(int)
        self._stats_lock: asyncio.Lock = asyncio.Lock()

    def set_ip_threat_score(self, ip: str, score: float) -> None:
        """Set or update the external threat score cached for an IP address."""
        self._external_threat_scores[ip] = float(score)

    @classmethod
    def normalize_user_agent(cls, user_agent: str) -> str:
        """Group similar User-Agent strings into canonical rate-limit buckets."""
        ua = user_agent.strip().lower()
        if not ua:
            return "ua:unknown"

        for bot in cls._KNOWN_BOTS:
            if bot in ua:
                return f"bot:{bot}"

        for client in cls._KNOWN_CLIENTS:
            if client in ua:
                return f"client:{client.rstrip('/')}"

        platform = (
            "mobile"
            if any(token in ua for token in ("mobile", "android", "iphone", "ipad"))
            else "desktop"
        )
        if "edg/" in ua or "edge/" in ua:
            return f"browser:edge:{platform}"
        if "opr/" in ua or "opera" in ua:
            return f"browser:opera:{platform}"
        if "samsungbrowser" in ua:
            return f"browser:samsung:{platform}"
        if "chrome/" in ua or "crios/" in ua:
            return f"browser:chrome:{platform}"
        if "firefox/" in ua or "fxios/" in ua:
            return f"browser:firefox:{platform}"
        if "safari/" in ua:
            return f"browser:safari:{platform}"

        stripped = re.sub(r"\([^)]*\)", " ", ua)
        stripped = re.sub(r"/[\d._-]+", "", stripped)
        tokens = re.findall(r"[a-z0-9_-]+", stripped)
        primary = tokens[0] if tokens else "generic"
        return f"other:{primary}"

    @staticmethod
    def _extract_ip(ctx: Dict[str, Any]) -> str:
        for key in ("ip", "client_ip", "remote_addr", "src_ip"):
            val = ctx.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
        return "0.0.0.0"

    @staticmethod
    def _extract_path(ctx: Dict[str, Any]) -> str:
        for key in ("path", "uri", "url_path", "endpoint"):
            val = ctx.get(key)
            if isinstance(val, str) and val.strip():
                base = val.strip().split("?", 1)[0]
                return base or "/"
        return "/"

    @staticmethod
    def _extract_user_agent(ctx: Dict[str, Any]) -> str:
        for key in ("user_agent", "ua"):
            val = ctx.get(key)
            if isinstance(val, str):
                return val
        headers = ctx.get("headers")
        if isinstance(headers, dict):
            for header_name, header_val in headers.items():
                if (
                    isinstance(header_name, str)
                    and header_name.lower() == "user-agent"
                    and isinstance(header_val, str)
                ):
                    return header_val
        return ""

    @staticmethod
    def _extract_timestamp(ctx: Dict[str, Any]) -> float:
        ts = ctx.get("timestamp")
        if isinstance(ts, (int, float)):
            return float(ts)
        return time.time()

    def _extract_external_threat_score(self, ctx: Dict[str, Any], ip: str) -> float:
        scores: List[float] = []
        for key in (
            "threat_score",
            "ip_threat_score",
            "prior_threat_score",
            "prior_score",
            "external_threat_score",
        ):
            val = ctx.get(key)
            if isinstance(val, (int, float)):
                scores.append(float(val))

        for key in ("agent_scores", "other_scores", "other_agent_scores", "scores"):
            container = ctx.get(key)
            if isinstance(container, dict):
                for agent_name, val in container.items():
                    if str(agent_name).lower() in ("rate_limiter", "advanced_rate_limiter"):
                        continue
                    if isinstance(val, (int, float)):
                        scores.append(float(val))
                    elif isinstance(val, dict) and isinstance(val.get("score"), (int, float)):
                        scores.append(float(val["score"]))
            elif isinstance(container, (list, tuple, set)):
                for item in container:
                    if isinstance(item, (int, float)):
                        scores.append(float(item))
                    elif isinstance(item, dict) and isinstance(item.get("score"), (int, float)):
                        scores.append(float(item["score"]))

        if scores:
            return max(scores)
        return self._external_threat_scores.get(ip, 0.0)

    def _get_ip_counter(self, ip: str) -> SlidingWindowCounter:
        counter = self._ip_counters.get(ip)
        if counter is None:
            counter = SlidingWindowCounter(
                window_seconds=self.config.per_ip_global_window,
                max_requests=self.config.per_ip_global_limit,
            )
            self._ip_counters[ip] = counter
        return counter

    def _get_ip_path_counter(self, ip: str, path: str) -> SlidingWindowCounter:
        key = (ip, path)
        counter = self._ip_path_counters.get(key)
        if counter is None:
            counter = SlidingWindowCounter(
                window_seconds=self.config.per_ip_path_window,
                max_requests=self.config.per_ip_path_limit,
            )
            self._ip_path_counters[key] = counter
        return counter

    def _get_ua_counter(self, ua_bucket: str) -> SlidingWindowCounter:
        counter = self._ua_counters.get(ua_bucket)
        if counter is None:
            counter = SlidingWindowCounter(
                window_seconds=self.config.per_ua_window,
                max_requests=self.config.per_ua_limit,
            )
            self._ua_counters[ua_bucket] = counter
        return counter

    def _get_burst_counter(self, ip: str) -> SlidingWindowCounter:
        counter = self._burst_counters.get(ip)
        if counter is None:
            counter = SlidingWindowCounter(
                window_seconds=self.config.burst_window,
                max_requests=self.config.burst_limit,
            )
            self._burst_counters[ip] = counter
        return counter

    def _get_slow_drip_counter(self, ip: str) -> SlidingWindowCounter:
        counter = self._slow_drip_counters.get(ip)
        if counter is None:
            counter = SlidingWindowCounter(
                window_seconds=self.config.slow_drip_window,
                max_requests=self.config.slow_drip_min_consecutive,
            )
            self._slow_drip_counters[ip] = counter
        return counter

    async def analyze(self, ctx: Dict[str, Any]) -> Dict[str, Any]:
        """Analyze a request context across all 6 independent rate-limit dimensions."""
        ip = self._extract_ip(ctx)
        path = self._extract_path(ctx)
        ua_bucket = self.normalize_user_agent(self._extract_user_agent(ctx))
        now = self._extract_timestamp(ctx)
        external_score = self._extract_external_threat_score(ctx, ip)

        tightened = external_score > self.config.adaptive_threat_threshold
        ip_global_limit = (
            max(1, self.config.per_ip_global_limit // 2)
            if tightened
            else self.config.per_ip_global_limit
        )
        ip_path_limit = (
            max(1, self.config.per_ip_path_limit // 2)
            if tightened
            else self.config.per_ip_path_limit
        )
        burst_limit = (
            max(1, self.config.burst_limit // 2)
            if tightened
            else self.config.burst_limit
        )
        slow_drip_min = (
            max(1, self.config.slow_drip_min_consecutive // 2)
            if tightened
            else self.config.slow_drip_min_consecutive
        )

        ip_counter = self._get_ip_counter(ip)
        ip_path_counter = self._get_ip_path_counter(ip, path)
        ua_counter = self._get_ua_counter(ua_bucket)
        burst_counter = self._get_burst_counter(ip)
        slow_drip_counter = self._get_slow_drip_counter(ip)

        (
            (ip_count, ip_hit, ip_retry),
            (ip_path_count, ip_path_hit, ip_path_retry),
            (ua_count, ua_hit, ua_retry),
            (global_count, global_hit, global_retry),
            (burst_count, burst_hit, burst_retry),
            (slow_drip_count, slow_drip_hit, slow_drip_retry),
        ) = await asyncio.gather(
            ip_counter.record(now, limit_override=ip_global_limit),
            ip_path_counter.record(now, limit_override=ip_path_limit),
            ua_counter.record(now),
            self._global_counter.record(now),
            burst_counter.record(now, limit_override=burst_limit),
            slow_drip_counter.record_and_detect_slow_drip(
                now,
                min_consecutive=slow_drip_min,
                target_interval=self.config.slow_drip_target_interval,
                tolerance=self.config.slow_drip_tolerance,
            ),
        )

        limits_hit: List[str] = []
        retries: List[int] = []
        reasons: List[str] = []

        if ip_hit:
            limits_hit.append("per_ip_global")
            retries.append(ip_retry)
            reasons.append(f"per-IP global limit exceeded ({ip_count}/{ip_global_limit} in 60s)")
        if ip_path_hit:
            limits_hit.append("per_ip_path")
            retries.append(ip_path_retry)
            reasons.append(
                f"per-IP path limit exceeded for {path} ({ip_path_count}/{ip_path_limit} in 60s)"
            )
        if ua_hit:
            limits_hit.append("per_ua")
            retries.append(ua_retry)
            reasons.append(
                f"per-User-Agent bucket '{ua_bucket}' limit exceeded ({ua_count}/{self.config.per_ua_limit} in 60s)"
            )
        if global_hit:
            limits_hit.append("global")
            retries.append(global_retry)
            reasons.append(
                f"global system-wide limit exceeded ({global_count}/{self.config.global_limit} in 10s)"
            )
        if burst_hit:
            limits_hit.append("burst")
            retries.append(burst_retry)
            reasons.append(f"burst detected ({burst_count}>{burst_limit} requests in 2s)")
        if slow_drip_hit:
            limits_hit.append("slow_drip")
            retries.append(slow_drip_retry)
            reasons.append(
                f"slow-drip bot pattern detected ({slow_drip_count} consecutive ~1s requests)"
            )

        blocked = bool(limits_hit)
        if blocked:
            score = max(self._dimension_scores[dim] for dim in limits_hit)
            if tightened:
                reasons.append(
                    f"adaptive tightening applied (prior threat score {external_score:.2f})"
                )
            reason = "; ".join(reasons)
            retry_after = max(retries) if retries else 1
        else:
            score = 0.0
            reason = "Within rate limits"
            retry_after = 0

        async with self._stats_lock:
            self._ip_request_counts[ip] += 1
            if blocked:
                self._ip_block_counts[ip] += 1

        request_counts: Dict[str, int] = {
            "per_ip_global": ip_count,
            "per_ip_path": ip_path_count,
            "per_ua": ua_count,
            "global": global_count,
            "burst": burst_count,
            "slow_drip_consecutive": slow_drip_count,
        }

        return {
            "score": score,
            "blocked": blocked,
            "reason": reason,
            "limits_hit": limits_hit,
            "retry_after": retry_after,
            "request_counts": request_counts,
        }

    async def get_stats(self) -> Dict[str, Any]:
        """Return per-IP request counts, block counts, and aggregate totals."""
        async with self._stats_lock:
            request_counts = dict(self._ip_request_counts)
            block_counts = {ip: self._ip_block_counts.get(ip, 0) for ip in request_counts}
            ip_counters_snapshot = [(ip, self._ip_counters.get(ip)) for ip in request_counts]

        per_ip: Dict[str, Dict[str, int]] = {}
        for ip, counter in ip_counters_snapshot:
            window_count = await counter.current_count() if counter is not None else 0
            per_ip[ip] = {
                "requests": request_counts[ip],
                "blocks": block_counts[ip],
                "active_window_requests": window_count,
            }

        return {
            "request_counts": request_counts,
            "block_counts": block_counts,
            "per_ip": per_ip,
            "total_requests": sum(request_counts.values()),
            "total_blocked": sum(block_counts.values()),
        }
