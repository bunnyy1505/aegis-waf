from __future__ import annotations

import asyncio
import logging
import os
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Final, Sequence

import httpx

logger = logging.getLogger(__name__)

ENV_SLACK_WEBHOOK_URL: Final[str] = "FIREWALL_SLACK_WEBHOOK_URL"
ENV_DISCORD_WEBHOOK_URL: Final[str] = "FIREWALL_DISCORD_WEBHOOK_URL"
ENV_GENERIC_WEBHOOK_URL: Final[str] = "FIREWALL_WEBHOOK_URL"

DEFAULT_DEDUP_TTL_SECONDS: Final[float] = 60.0
DEFAULT_RATE_LIMIT_PER_MINUTE: Final[int] = 20
DEFAULT_QUEUE_MAXSIZE: Final[int] = 1000
DEFAULT_HTTP_TIMEOUT_SECONDS: Final[float] = 10.0

SLACK_SEVERITY_COLORS: Final[dict[str, str]] = {
    "CRITICAL": "#DC2626",
    "HIGH": "#EA580C",
    "MEDIUM": "#EAB308",
}
DEFAULT_SLACK_COLOR: Final[str] = "#6B7280"

DISCORD_SEVERITY_COLORS: Final[dict[str, int]] = {
    "CRITICAL": 0xDC2626,
    "HIGH": 0xEA580C,
    "MEDIUM": 0xEAB308,
}
DEFAULT_DISCORD_COLOR: Final[int] = 0x6B7280


def _normalize_severity(severity: str) -> str:
    return severity.strip().upper() or "MEDIUM"


def _format_timestamp(ts: datetime | float | int | str) -> str:
    if isinstance(ts, datetime):
        dt = ts if ts.tzinfo is not None else ts.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat()
    if isinstance(ts, (int, float)):
        return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()
    return str(ts)


def _truncate(text: str, max_length: int) -> str:
    if len(text) <= max_length:
        return text
    if max_length <= 3:
        return text[:max_length]
    return f"{text[: max_length - 3]}..."


def _extract_threat_type(event: AlertEvent) -> str:
    if event.reasons:
        return event.reasons[0]
    if event.agent_scores:
        return max(event.agent_scores, key=lambda name: event.agent_scores[name])
    return event.verdict


@dataclass(slots=True)
class AlertEvent:
    """Represents a security alert event emitted by the web application firewall."""

    request_id: str
    ip: str
    path: str
    method: str
    verdict: str
    score: float
    reasons: list[str] = field(default_factory=list)
    agent_scores: dict[str, float] = field(default_factory=dict)
    timestamp: datetime | float | str = field(
        default_factory=lambda: datetime.now(timezone.utc)
    )


class TokenBucket:
    """Async-safe token bucket rate limiter (single-event-loop safe)."""

    def __init__(self, capacity: float, refill_per_second: float) -> None:
        if capacity <= 0:
            raise ValueError("capacity must be positive")
        if refill_per_second <= 0:
            raise ValueError("refill_per_second must be positive")
        self._capacity: float = float(capacity)
        self._refill_per_second: float = float(refill_per_second)
        self._tokens: float = float(capacity)
        self._last_refill: float = time.monotonic()

    @property
    def available_tokens(self) -> float:
        self._refill()
        return self._tokens

    def _refill(self) -> None:
        now = time.monotonic()
        elapsed = max(0.0, now - self._last_refill)
        self._tokens = min(
            self._capacity,
            self._tokens + elapsed * self._refill_per_second,
        )
        self._last_refill = now

    def consume(self, tokens: float = 1.0) -> bool:
        self._refill()
        if self._tokens >= tokens:
            self._tokens -= tokens
            return True
        return False


class BaseAlerter(ABC):
    """Abstract base class for asynchronous webhook alerting channels."""

    def __init__(
        self,
        webhook_url: str,
        timeout: float = DEFAULT_HTTP_TIMEOUT_SECONDS,
    ) -> None:
        if not webhook_url:
            raise ValueError("webhook_url must not be empty")
        self.webhook_url: str = webhook_url
        self.timeout: float = timeout

    @abstractmethod
    def build_payload(self, event: AlertEvent, severity: str) -> dict[str, object]:
        """Build the channel-specific JSON payload."""

    async def send(
        self,
        event: AlertEvent,
        severity: str,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        payload = self.build_payload(event, severity)
        if client is not None:
            response = await client.post(self.webhook_url, json=payload)
            response.raise_for_status()
            return

        async with httpx.AsyncClient(timeout=self.timeout) as local_client:
            response = await local_client.post(self.webhook_url, json=payload)
            response.raise_for_status()


class SlackAlerter(BaseAlerter):
    """Dispatches WAF alerts as Slack Block Kit messages with severity color sidebars."""

    def build_payload(self, event: AlertEvent, severity: str) -> dict[str, object]:
        sev = _normalize_severity(severity)
        color = SLACK_SEVERITY_COLORS.get(sev, DEFAULT_SLACK_COLOR)
        timestamp_iso = _format_timestamp(event.timestamp)
        reasons_text = ", ".join(event.reasons) if event.reasons else "None"
        header_text = _truncate(f"[{sev}] WAF Alert: {event.verdict}", 150)

        blocks: list[dict[str, object]] = [
            {
                "type": "header",
                "text": {
                    "type": "plain_text",
                    "text": header_text,
                    "emoji": True,
                },
            },
            {
                "type": "section",
                "fields": [
                    {
                        "type": "mrkdwn",
                        "text": f"*IP Address:*\n`{event.ip}`",
                    },
                    {
                        "type": "mrkdwn",
                        "text": f"*Path:*\n`{_truncate(f'{event.method} {event.path}', 1000)}`",
                    },
                    {
                        "type": "mrkdwn",
                        "text": f"*Score:*\n{event.score:.2f}",
                    },
                    {
                        "type": "mrkdwn",
                        "text": f"*Reasons:*\n{_truncate(reasons_text, 1900)}",
                    },
                ],
            },
            {
                "type": "context",
                "elements": [
                    {
                        "type": "mrkdwn",
                        "text": (
                            f"Request ID: `{event.request_id}` | "
                            f"Verdict: *{event.verdict}* | "
                            f"Timestamp: {timestamp_iso}"
                        ),
                    }
                ],
            },
        ]

        return {
            "text": header_text,
            "attachments": [
                {
                    "color": color,
                    "blocks": blocks,
                }
            ],
        }


class DiscordAlerter(BaseAlerter):
    """Dispatches WAF alerts as Discord embeds with severity color coding."""

    def build_payload(self, event: AlertEvent, severity: str) -> dict[str, object]:
        sev = _normalize_severity(severity)
        color = DISCORD_SEVERITY_COLORS.get(sev, DEFAULT_DISCORD_COLOR)
        timestamp_iso = _format_timestamp(event.timestamp)
        reasons_text = (
            "\n".join(f"- {reason}" for reason in event.reasons)
            if event.reasons
            else "None"
        )
        agent_scores_text = (
            ", ".join(
                f"{agent}: {value:.2f}"
                for agent, value in sorted(event.agent_scores.items())
            )
            if event.agent_scores
            else "None"
        )

        embed: dict[str, object] = {
            "title": _truncate(f"[{sev}] WAF Alert: {event.verdict}", 256),
            "color": color,
            "fields": [
                {"name": "IP", "value": f"`{event.ip}`", "inline": True},
                {
                    "name": "Path",
                    "value": _truncate(f"`{event.method} {event.path}`", 1024),
                    "inline": True,
                },
                {"name": "Score", "value": f"{event.score:.2f}", "inline": True},
                {
                    "name": "Reasons",
                    "value": _truncate(reasons_text, 1024),
                    "inline": False,
                },
                {
                    "name": "Agent Scores",
                    "value": _truncate(agent_scores_text, 1024),
                    "inline": False,
                },
                {
                    "name": "Request ID",
                    "value": f"`{event.request_id}`",
                    "inline": True,
                },
                {"name": "Verdict", "value": event.verdict, "inline": True},
            ],
            "timestamp": timestamp_iso,
            "footer": {"text": "Web Application Firewall"},
        }

        return {"embeds": [embed]}


class GenericWebhookAlerter(BaseAlerter):
    """Dispatches WAF alerts as raw JSON payloads to an arbitrary HTTP webhook."""

    def __init__(
        self,
        webhook_url: str,
        timeout: float = DEFAULT_HTTP_TIMEOUT_SECONDS,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(webhook_url=webhook_url, timeout=timeout)
        self.headers: dict[str, str] = dict(headers) if headers else {}

    def build_payload(self, event: AlertEvent, severity: str) -> dict[str, object]:
        sev = _normalize_severity(severity)
        return {
            "severity": sev,
            "request_id": event.request_id,
            "ip": event.ip,
            "path": event.path,
            "method": event.method,
            "verdict": event.verdict,
            "score": event.score,
            "reasons": list(event.reasons),
            "agent_scores": dict(event.agent_scores),
            "timestamp": _format_timestamp(event.timestamp),
        }

    async def send(
        self,
        event: AlertEvent,
        severity: str,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        payload = self.build_payload(event, severity)
        headers = self.headers or None
        if client is not None:
            response = await client.post(
                self.webhook_url, json=payload, headers=headers
            )
            response.raise_for_status()
            return

        async with httpx.AsyncClient(timeout=self.timeout) as local_client:
            response = await local_client.post(
                self.webhook_url, json=payload, headers=headers
            )
            response.raise_for_status()


class AlertManager:
    """Non-blocking, deduplicated, rate-limited multi-channel WAF alert manager."""

    def __init__(
        self,
        channels: Sequence[BaseAlerter] | None = None,
        *,
        slack_webhook_url: str | None = None,
        discord_webhook_url: str | None = None,
        webhook_url: str | None = None,
        dedup_ttl_seconds: float = DEFAULT_DEDUP_TTL_SECONDS,
        max_alerts_per_minute: int = DEFAULT_RATE_LIMIT_PER_MINUTE,
        queue_maxsize: int = DEFAULT_QUEUE_MAXSIZE,
        http_timeout: float = DEFAULT_HTTP_TIMEOUT_SECONDS,
        max_dedup_entries: int = 10000,
    ) -> None:
        self._timeout: float = http_timeout
        self.channels: list[BaseAlerter] = (
            list(channels)
            if channels is not None
            else self._build_channels_from_config(
                slack_webhook_url=slack_webhook_url,
                discord_webhook_url=discord_webhook_url,
                webhook_url=webhook_url,
                timeout=http_timeout,
            )
        )
        self._dedup_ttl: float = dedup_ttl_seconds
        self._max_dedup_entries: int = max_dedup_entries
        self._dedup_cache: dict[str, float] = {}
        self._rate_limiter: TokenBucket = TokenBucket(
            capacity=float(max_alerts_per_minute),
            refill_per_second=float(max_alerts_per_minute) / 60.0,
        )
        self._queue: asyncio.Queue[tuple[AlertEvent, str] | None] = asyncio.Queue(
            maxsize=queue_maxsize
        )
        self._client: httpx.AsyncClient | None = None
        self._worker_task: asyncio.Task[None] | None = None
        self._running: bool = False

    @staticmethod
    def _build_channels_from_config(
        *,
        slack_webhook_url: str | None,
        discord_webhook_url: str | None,
        webhook_url: str | None,
        timeout: float,
    ) -> list[BaseAlerter]:
        resolved_slack = (
            slack_webhook_url
            if slack_webhook_url is not None
            else os.getenv(ENV_SLACK_WEBHOOK_URL, "")
        ).strip()
        resolved_discord = (
            discord_webhook_url
            if discord_webhook_url is not None
            else os.getenv(ENV_DISCORD_WEBHOOK_URL, "")
        ).strip()
        resolved_generic = (
            webhook_url
            if webhook_url is not None
            else os.getenv(ENV_GENERIC_WEBHOOK_URL, "")
        ).strip()

        configured: list[BaseAlerter] = []
        if resolved_slack:
            configured.append(SlackAlerter(resolved_slack, timeout=timeout))
        if resolved_discord:
            configured.append(DiscordAlerter(resolved_discord, timeout=timeout))
        if resolved_generic:
            configured.append(GenericWebhookAlerter(resolved_generic, timeout=timeout))
        return configured

    @property
    def is_running(self) -> bool:
        return (
            self._running
            and self._worker_task is not None
            and not self._worker_task.done()
        )

    async def start(self) -> None:
        """Initialize the shared HTTP client and start the background worker task."""
        if self.is_running:
            return
        if self._client is None:
            self._client = httpx.AsyncClient(timeout=self._timeout)
        self._running = True
        self._worker_task = asyncio.create_task(
            self._worker_loop(),
            name="alert-manager-worker",
        )

    async def stop(self, drain_timeout: float = 5.0) -> None:
        """Gracefully drain queued alerts, stop the worker task, and close HTTP resources."""
        self._running = False
        if self._worker_task is not None:
            if not self._worker_task.done():
                try:
                    self._queue.put_nowait(None)
                    await asyncio.wait_for(self._worker_task, timeout=drain_timeout)
                except asyncio.QueueFull:
                    try:
                        await asyncio.wait_for(
                            self._queue.join(), timeout=drain_timeout
                        )
                    except asyncio.TimeoutError:
                        logger.warning(
                            "Timed out draining full alert queue after %.1fs",
                            drain_timeout,
                        )
                    self._worker_task.cancel()
                    await asyncio.gather(self._worker_task, return_exceptions=True)
                except asyncio.TimeoutError:
                    logger.warning(
                        "Timed out waiting for alert worker shutdown after %.1fs",
                        drain_timeout,
                    )
                    self._worker_task.cancel()
                    await asyncio.gather(self._worker_task, return_exceptions=True)
            else:
                await asyncio.gather(self._worker_task, return_exceptions=True)
            self._worker_task = None

        if self._client is not None:
            await self._client.aclose()
            self._client = None

    async def __aenter__(self) -> AlertManager:
        await self.start()
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: object,
    ) -> None:
        await self.stop()

    def _is_duplicate(self, event: AlertEvent) -> bool:
        threat_type = _extract_threat_type(event)
        dedup_key = f"{event.ip}:{threat_type}"
        now = time.monotonic()

        expires_at = self._dedup_cache.get(dedup_key)
        if expires_at is not None and now < expires_at:
            return True

        self._dedup_cache[dedup_key] = now + self._dedup_ttl
        if len(self._dedup_cache) > self._max_dedup_entries:
            expired_keys = [
                key for key, expiry in self._dedup_cache.items() if now >= expiry
            ]
            for key in expired_keys:
                del self._dedup_cache[key]
        return False

    async def send_alert(self, event: AlertEvent, severity: str) -> bool:
        """Enqueue an alert without blocking request handling, or dispatch immediately if not started."""
        if not self.channels:
            return False

        if self._is_duplicate(event):
            logger.debug(
                "Skipping duplicate alert for ip=%s request_id=%s",
                event.ip,
                event.request_id,
            )
            return False

        if not self._rate_limiter.consume():
            logger.warning(
                "Alert rate limit exceeded; dropping alert request_id=%s",
                event.request_id,
            )
            return False

        normalized_severity = _normalize_severity(severity)

        if self.is_running:
            try:
                self._queue.put_nowait((event, normalized_severity))
                return True
            except asyncio.QueueFull:
                logger.warning(
                    "Alert queue is full; dropping alert request_id=%s",
                    event.request_id,
                )
                return False

        await self._dispatch_all(event, normalized_severity)
        return True

    async def _worker_loop(self) -> None:
        while True:
            item = await self._queue.get()
            try:
                if item is None:
                    return
                event, severity = item
                await self._dispatch_all(event, severity)
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception("Unhandled exception while dispatching alert")
            finally:
                self._queue.task_done()

    async def _dispatch_all(self, event: AlertEvent, severity: str) -> None:
        if not self.channels:
            return

        if self._client is not None:
            await self._send_concurrently(self._client, event, severity)
            return

        async with httpx.AsyncClient(timeout=self._timeout) as temporary_client:
            await self._send_concurrently(temporary_client, event, severity)

    async def _send_concurrently(
        self,
        client: httpx.AsyncClient,
        event: AlertEvent,
        severity: str,
    ) -> None:
        tasks = [
            channel.send(event, severity, client=client) for channel in self.channels
        ]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        for channel, result in zip(self.channels, results):
            if isinstance(result, BaseException):
                logger.error(
                    "Failed sending alert via %s for request_id=%s: %s",
                    type(channel).__name__,
                    event.request_id,
                    result,
                )
