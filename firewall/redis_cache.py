from __future__ import annotations

import asyncio
from collections import OrderedDict, deque
import hashlib
import json
import logging
import math
import os
import time
from typing import Any
from urllib.parse import parse_qsl
import uuid

try:
    import redis.asyncio as aioredis
    from redis.exceptions import RedisError
except ImportError:  # pragma: no cover - optional runtime dependency
    aioredis = None  # type: ignore[assignment]

    class RedisError(Exception):
        """Fallback exception when redis package is not installed."""


logger = logging.getLogger("aegiswaf.redis_cache")

ALLOW_DECISION_TTL = 30
BLOCK_DECISION_TTL = 300
DEFAULT_BLACKLIST_TTL = 86400
DEFAULT_MAX_MEMORY_ITEMS = 10_000
DEFAULT_RECONNECT_COOLDOWN = 30.0
DEFAULT_KEY_PREFIX = "aegiswaf"


class _MemoryTTLCache:
    """Bounded OrderedDict-backed store with manual monotonic TTL tracking."""

    def __init__(self, max_items: int = DEFAULT_MAX_MEMORY_ITEMS) -> None:
        if max_items <= 0:
            raise ValueError("max_items must be positive")
        self._max_items = max_items
        self._store: OrderedDict[str, tuple[Any, float | None]] = OrderedDict()

    def get(self, key: str) -> Any | None:
        entry = self._store.get(key)
        if entry is None:
            return None
        value, expires_at = entry
        if expires_at is not None and time.monotonic() >= expires_at:
            self._store.pop(key, None)
            return None
        self._store.move_to_end(key)
        return value

    def set(self, key: str, value: Any, ttl: float | None = None) -> None:
        if ttl is not None and ttl <= 0:
            self._store.pop(key, None)
            return

        expires_at = (time.monotonic() + ttl) if ttl is not None else None
        if key in self._store:
            self._store.move_to_end(key)
        self._store[key] = (value, expires_at)

        self._evict_if_needed()

    def delete(self, key: str) -> None:
        self._store.pop(key, None)

    def clear(self) -> None:
        self._store.clear()

    def _evict_if_needed(self) -> None:
        if len(self._store) <= self._max_items:
            return

        now = time.monotonic()
        expired_keys = [
            k
            for k, (_, exp) in self._store.items()
            if exp is not None and now >= exp
        ]
        for k in expired_keys:
            self._store.pop(k, None)

        while len(self._store) > self._max_items:
            self._store.popitem(last=False)


class FirewallCache:
    """Distributed Redis-backed cache for AegisWAF with in-memory fallback."""

    def __init__(
        self,
        redis_url: str | None = None,
        *,
        key_prefix: str = DEFAULT_KEY_PREFIX,
        max_memory_items: int = DEFAULT_MAX_MEMORY_ITEMS,
        reconnect_cooldown: float = DEFAULT_RECONNECT_COOLDOWN,
        socket_timeout: float = 1.0,
        socket_connect_timeout: float = 1.0,
    ) -> None:
        self._redis_url = (
            redis_url
            if redis_url is not None
            else os.getenv("FIREWALL_REDIS_URL", "").strip() or None
        )
        self._prefix = key_prefix.rstrip(":")
        self._reconnect_cooldown = reconnect_cooldown
        self._socket_timeout = socket_timeout
        self._socket_connect_timeout = socket_connect_timeout

        self._client: Any = None
        self._redis_down_until: float = 0.0
        self._connect_lock = asyncio.Lock()
        self._memory_lock = asyncio.Lock()

        self._decisions = _MemoryTTLCache(max_items=max_memory_items)
        self._rates = _MemoryTTLCache(max_items=max_memory_items)
        self._blacklist = _MemoryTTLCache(max_items=max_memory_items)

    async def __aenter__(self) -> FirewallCache:
        await self._get_client()
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.close()

    @property
    def using_fallback(self) -> bool:
        if not self._redis_url or aioredis is None:
            return True
        return time.monotonic() < self._redis_down_until

    async def close(self) -> None:
        if self._client is not None:
            try:
                await self._client.aclose()
            except Exception:
                pass
            finally:
                self._client = None

    async def _get_client(self) -> Any | None:
        if not self._redis_url or aioredis is None:
            return None
        if time.monotonic() < self._redis_down_until:
            return None
        if self._client is not None:
            return self._client

        async with self._connect_lock:
            if time.monotonic() < self._redis_down_until:
                return None
            if self._client is not None:
                return self._client
            try:
                client = aioredis.from_url(
                    self._redis_url,
                    encoding="utf-8",
                    decode_responses=True,
                    socket_timeout=self._socket_timeout,
                    socket_connect_timeout=self._socket_connect_timeout,
                    health_check_interval=30,
                )
                await client.ping()
                self._client = client
                return self._client
            except (RedisError, OSError, asyncio.TimeoutError, ValueError) as exc:
                self._mark_redis_unavailable(exc)
                return None

    def _mark_redis_unavailable(self, exc: Exception) -> None:
        now = time.monotonic()
        if now >= self._redis_down_until:
            logger.warning(
                "Redis unavailable (%s); falling back to in-memory OrderedDict cache for %.1fs",
                exc,
                self._reconnect_cooldown,
            )
        self._redis_down_until = now + self._reconnect_cooldown
        if self._client is not None:
            client = self._client
            self._client = None
            try:
                loop = asyncio.get_running_loop()
                loop.create_task(client.aclose())
            except RuntimeError:
                pass

    def _key(self, namespace: str, identifier: str) -> str:
        return f"{self._prefix}:{namespace}:{identifier}"

    async def get_decision(self, request_hash: str) -> dict[str, Any] | None:
        client = await self._get_client()
        if client is not None:
            try:
                raw = await client.get(self._key("decision", request_hash))
                if raw is None:
                    return None
                parsed = json.loads(raw)
                return parsed if isinstance(parsed, dict) else None
            except (RedisError, OSError, asyncio.TimeoutError, json.JSONDecodeError) as exc:
                if isinstance(exc, json.JSONDecodeError):
                    logger.warning("Corrupt decision JSON in Redis for %s", request_hash)
                    return None
                self._mark_redis_unavailable(exc)

        async with self._memory_lock:
            cached = self._decisions.get(request_hash)
            return dict(cached) if isinstance(cached, dict) else None

    async def cache_decision(
        self,
        request_hash: str,
        decision: dict[str, Any],
        ttl: int | None = None,
    ) -> None:
        if ttl is None:
            action = str(decision.get("action", "")).upper()
            is_blocked = action == "BLOCK" or bool(decision.get("blocked", False))
            ttl = BLOCK_DECISION_TTL if is_blocked else ALLOW_DECISION_TTL

        if ttl <= 0:
            return

        client = await self._get_client()
        if client is not None:
            try:
                payload = json.dumps(decision, default=str)
                await client.set(self._key("decision", request_hash), payload, ex=int(ttl))
                return
            except (RedisError, OSError, asyncio.TimeoutError) as exc:
                self._mark_redis_unavailable(exc)

        async with self._memory_lock:
            self._decisions.set(request_hash, dict(decision), ttl=float(ttl))

    async def get_rate_count(self, key: str, window: int) -> int:
        if window <= 0:
            return 0

        client = await self._get_client()
        if client is not None:
            redis_key = self._key("rate", key)
            now = time.time()
            cutoff = now - window
            try:
                async with client.pipeline(transaction=True) as pipe:
                    pipe.zremrangebyscore(redis_key, "-inf", cutoff)
                    pipe.zcount(redis_key, cutoff, "+inf")
                    results = await pipe.execute()
                return int(results[1])
            except (RedisError, OSError, asyncio.TimeoutError) as exc:
                self._mark_redis_unavailable(exc)

        async with self._memory_lock:
            return self._memory_rate_count(key, window, increment=False)

    async def increment_rate(self, key: str, window: int) -> int:
        if window <= 0:
            return 0

        client = await self._get_client()
        if client is not None:
            redis_key = self._key("rate", key)
            now = time.time()
            cutoff = now - window
            member = f"{now:.6f}:{uuid.uuid4().hex}"
            try:
                async with client.pipeline(transaction=True) as pipe:
                    pipe.zremrangebyscore(redis_key, "-inf", cutoff)
                    pipe.zadd(redis_key, {member: now})
                    pipe.zcard(redis_key)
                    pipe.expire(redis_key, max(1, int(math.ceil(window))))
                    results = await pipe.execute()
                return int(results[2])
            except (RedisError, OSError, asyncio.TimeoutError) as exc:
                self._mark_redis_unavailable(exc)

        async with self._memory_lock:
            return self._memory_rate_count(key, window, increment=True)

    def _memory_rate_count(self, key: str, window: int, *, increment: bool) -> int:
        now = time.monotonic()
        cutoff = now - window
        timestamps: deque[float] | None = self._rates.get(key)
        if timestamps is None:
            if not increment:
                return 0
            timestamps = deque()

        while timestamps and timestamps[0] <= cutoff:
            timestamps.popleft()

        if increment:
            timestamps.append(now)

        if timestamps:
            self._rates.set(key, timestamps, ttl=float(window))
        else:
            self._rates.delete(key)

        return len(timestamps)

    async def add_to_blacklist(
        self,
        ip: str,
        reason: str,
        ttl: int = DEFAULT_BLACKLIST_TTL,
    ) -> None:
        entry = {
            "ip": ip,
            "reason": reason,
            "added_at": time.time(),
            "ttl": ttl,
        }

        client = await self._get_client()
        if client is not None:
            redis_key = self._key("blacklist", ip)
            try:
                payload = json.dumps(entry)
                if ttl is not None and ttl > 0:
                    await client.set(redis_key, payload, ex=int(ttl))
                else:
                    await client.set(redis_key, payload)
                return
            except (RedisError, OSError, asyncio.TimeoutError) as exc:
                self._mark_redis_unavailable(exc)

        mem_ttl = float(ttl) if (ttl is not None and ttl > 0) else None
        async with self._memory_lock:
            self._blacklist.set(ip, entry, ttl=mem_ttl)

    async def is_blacklisted(self, ip: str) -> bool:
        client = await self._get_client()
        if client is not None:
            try:
                return bool(await client.exists(self._key("blacklist", ip)))
            except (RedisError, OSError, asyncio.TimeoutError) as exc:
                self._mark_redis_unavailable(exc)

        async with self._memory_lock:
            return self._blacklist.get(ip) is not None

    async def publish_event(self, channel: str, event: dict[str, Any]) -> int:
        payload = json.dumps(event, default=str)
        client = await self._get_client()
        if client is not None:
            try:
                return int(await client.publish(channel, payload))
            except (RedisError, OSError, asyncio.TimeoutError) as exc:
                self._mark_redis_unavailable(exc)

        logger.debug("In-memory mode: dropped pub/sub event on channel %s", channel)
        return 0

    def _hash_request(self, ctx: dict[str, Any]) -> str:
        method = str(ctx.get("method") or "GET").strip().upper()
        path = str(ctx.get("path") or "/")

        raw_params = ctx.get("params") if "params" in ctx else ctx.get("query_params")
        sorted_params = self._normalize_params(raw_params)

        body_snippet = self._normalize_body(ctx.get("body", ""))

        canonical = json.dumps(
            [method, path, sorted_params, body_snippet],
            separators=(",", ":"),
            ensure_ascii=False,
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    @staticmethod
    def _normalize_params(raw_params: Any) -> list[tuple[str, str]]:
        if not raw_params:
            return []
        if isinstance(raw_params, str):
            return sorted(parse_qsl(raw_params.lstrip("?"), keep_blank_values=True))
        if isinstance(raw_params, dict):
            pairs: list[tuple[str, str]] = []
            for k, v in raw_params.items():
                key_str = str(k)
                if isinstance(v, (list, tuple)):
                    for item in v:
                        pairs.append((key_str, str(item)))
                else:
                    pairs.append((key_str, str(v)))
            return sorted(pairs)
        if isinstance(raw_params, (list, tuple)):
            pairs = []
            for item in raw_params:
                if isinstance(item, (list, tuple)) and len(item) == 2:
                    pairs.append((str(item[0]), str(item[1])))
                else:
                    pairs.append((str(item), ""))
            return sorted(pairs)
        return [(str(raw_params), "")]

    @staticmethod
    def _normalize_body(raw_body: Any) -> str:
        if raw_body is None:
            return ""
        if isinstance(raw_body, (bytes, bytearray)):
            return bytes(raw_body[:512]).decode("utf-8", errors="replace")
        if isinstance(raw_body, (dict, list)):
            return json.dumps(
                raw_body,
                sort_keys=True,
                separators=(",", ":"),
                default=str,
            )[:512]
        return str(raw_body)[:512]
