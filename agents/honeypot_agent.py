"""
Honeypot Trap Detection Agent for Web Application Firewall (WAF).

This module implements the HoneypotAgent and HoneypotTrapDB for detecting,
tracking, and mitigating malicious clients probing fake administration endpoints,
sensitive configuration files, and system paths.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import logging
import posixpath
import time
from typing import Any, Dict, List, Optional, Set, Union
import urllib.parse

logger = logging.getLogger("firewall.agents.honeypot")

# Default set of fake administrative, debug, and sensitive paths that legitimate users should never hit
HONEYPOT_PATHS: Set[str] = {
    "/admin",
    "/wp-admin",
    "/phpMyAdmin",
    "/.env",
    "/.git/config",
    "/config.php",
    "/backup.zip",
    "/api/v0/admin",
    "/console",
    "/actuator",
    "/debug",
    "/shell",
    "/cmd",
    "/.aws/credentials",
    "/etc/passwd",
    "/proc/self/environ",
    "/server-status",
    "/xmlrpc.php",
    "/.htpasswd",
}


class HoneypotTrapDB(dict):
    """
    In-memory dictionary tracking IP addresses that hit honeypot traps.
    Maps: IP -> {"hit_count": int, "paths": List[str], "first_seen": float, "last_seen": float}
    """

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self._lock = asyncio.Lock()

    def record_hit(self, ip: str, path: str, timestamp: Optional[float] = None) -> Dict[str, Any]:
        """
        Record a honeypot hit for the specified IP address.
        Updates hit_count, unique paths targeted, and timestamps.
        """
        ts = float(timestamp) if timestamp is not None else time.time()
        if ip not in self:
            entry: Dict[str, Any] = {
                "hit_count": 1,
                "paths": [path],
                "first_seen": ts,
                "last_seen": ts,
            }
            self[ip] = entry
            return entry
        else:
            entry = self[ip]
            entry["hit_count"] += 1
            if path not in entry["paths"]:
                entry["paths"].append(path)
            entry["last_seen"] = ts
            return entry

    def get_hit_count(self, ip: str) -> int:
        """Return the number of honeypot hits recorded for an IP."""
        if ip in self:
            return int(self[ip].get("hit_count", 0))
        return 0

    def get_ip_record(self, ip: str) -> Optional[Dict[str, Any]]:
        """Return the record dictionary for a given IP."""
        return self.get(ip)

    def reset_ip(self, ip: str) -> bool:
        """
        Reset/remove an IP from the trapped database.
        Returns True if the IP existed and was removed, False otherwise.
        """
        if ip in self:
            del self[ip]
            return True
        return False

    def get_trapped_ips(self) -> List[Dict[str, Any]]:
        """Return a list of all trapped IPs and their complete hit history."""
        records: List[Dict[str, Any]] = []
        for ip, data in self.items():
            records.append({
                "ip": ip,
                "hit_count": data.get("hit_count", 0),
                "paths": list(data.get("paths", [])),
                "first_seen": data.get("first_seen"),
                "last_seen": data.get("last_seen"),
            })
        return records


class HoneypotAgent:
    """
    Honeypot trap detection agent for a web application firewall.
    Monitors incoming HTTP requests against fake admin/config paths,
    records repeat offenders, and escalates threat scores for all subsequent traffic.
    """

    HONEYPOT_PATHS: Set[str] = HONEYPOT_PATHS

    def __init__(
        self,
        honeypot_paths: Optional[Set[str]] = None,
        trap_db: Optional[HoneypotTrapDB] = None,
        honeypot_score: float = 1.0,
        escalated_score: float = 0.9,
        block_threshold: float = 0.8,
        escalate_per_hit: float = 0.05,
        whitelist: Optional[Set[str]] = None,
    ) -> None:
        """
        Initialize the HoneypotAgent.

        Args:
            honeypot_paths: Optional custom set of honeypot trap paths.
            trap_db: Optional custom or shared HoneypotTrapDB instance.
            honeypot_score: Threat score assigned when a honeypot path is directly accessed.
            escalated_score: Base threat score for future requests from trapped IPs.
            block_threshold: Threat score threshold at or above which requests are blocked.
            escalate_per_hit: Additional penalty increment for repeat honeypot offenders.
            whitelist: Optional set of IP addresses immune to honeypot trapping.
        """
        self.honeypot_paths: Set[str] = (
            set(honeypot_paths) if honeypot_paths is not None else set(self.HONEYPOT_PATHS)
        )
        self.trap_db: HoneypotTrapDB = (
            trap_db if trap_db is not None else HoneypotTrapDB()
        )
        self.honeypot_score: float = float(honeypot_score)
        self.escalated_score: float = float(escalated_score)
        self.block_threshold: float = float(block_threshold)
        self.escalate_per_hit: float = float(escalate_per_hit)
        self.whitelisted_ips: Set[str] = set(whitelist) if whitelist else set()
        self._lock = asyncio.Lock()

    def _extract_client_ip(self, request_context: Union[Dict[str, Any], Any]) -> str:
        """Extract client IP from request context or proxy forwarding headers."""
        ip = None
        headers = {}

        if isinstance(request_context, dict):
            ip = (
                request_context.get("client_ip")
                or request_context.get("ip")
                or request_context.get("remote_addr")
            )
            headers = request_context.get("headers") or {}
        else:
            ip = getattr(request_context, "client_ip", None) or getattr(request_context, "ip", None)
            headers = getattr(request_context, "headers", {}) or {}

        if ip:
            return str(ip).strip()

        if isinstance(headers, dict):
            norm_headers = {str(k).lower(): str(v) for k, v in headers.items()}
            if "x-forwarded-for" in norm_headers:
                forwarded = norm_headers["x-forwarded-for"].split(",")[0].strip()
                if forwarded:
                    return forwarded
            if "x-real-ip" in norm_headers:
                real_ip = norm_headers["x-real-ip"].strip()
                if real_ip:
                    return real_ip

        return "127.0.0.1"

    def _extract_path(self, request_context: Union[Dict[str, Any], Any]) -> str:
        """Extract request path from request context."""
        if isinstance(request_context, dict):
            raw = (
                request_context.get("path")
                or request_context.get("url")
                or request_context.get("uri")
                or request_context.get("endpoint")
                or "/"
            )
        else:
            raw = (
                getattr(request_context, "path", None)
                or getattr(request_context, "url", None)
                or getattr(request_context, "uri", None)
                or "/"
            )
        return str(raw).strip()

    def _match_honeypot(self, raw_path: str) -> Optional[str]:
        """
        Check if an incoming path matches any configured honeypot trap.
        Supports normalized paths, unquoted characters, prefix directories, and sensitive file targets.
        Returns the matched trap path string, or None.
        """
        if not raw_path:
            return None

        # Parse URL to isolate path component from query parameters and fragments
        parsed = urllib.parse.urlsplit(raw_path)
        path = parsed.path or "/"

        # Decode URL-encoded characters
        unquoted = urllib.parse.unquote(path)

        # Normalize directory separators and resolve '..' sequences
        normalized = posixpath.normpath(unquoted)
        if not normalized.startswith("/"):
            normalized = "/" + normalized

        # 1. Exact match against defined honeypot paths
        if path in self.honeypot_paths:
            return path
        if unquoted in self.honeypot_paths:
            return unquoted
        if normalized in self.honeypot_paths:
            return normalized

        # Check trailing slash stripped variant
        stripped_norm = normalized.rstrip("/")
        if stripped_norm in self.honeypot_paths:
            return stripped_norm

        # 2. Case-insensitive exact match
        lower_stripped = stripped_norm.lower()
        for trap in self.honeypot_paths:
            if lower_stripped == trap.lower().rstrip("/"):
                return trap

        # 3. Directory prefix match (e.g., /admin/users, /wp-admin/install.php, /actuator/health)
        for trap in self.honeypot_paths:
            trap_prefix = trap.rstrip("/") + "/"
            if normalized.startswith(trap_prefix) or normalized.lower().startswith(trap_prefix.lower()):
                return trap

        # 4. Sensitive file and configuration target matching (e.g., /app/.env, /../../etc/passwd)
        sensitive_file_traps = {
            "/.env",
            "/.git/config",
            "/config.php",
            "/backup.zip",
            "/.aws/credentials",
            "/etc/passwd",
            "/proc/self/environ",
            "/server-status",
            "/xmlrpc.php",
            "/.htpasswd",
        }
        for trap in self.honeypot_paths:
            if trap in sensitive_file_traps:
                if normalized.endswith(trap) or normalized.lower().endswith(trap.lower()):
                    return trap

        return None

    def _calculate_escalated_score(self, prior_hits: int) -> float:
        """
        Calculate escalated threat score for an IP based on prior honeypot hits.
        Ensures score increases with repeat infractions up to maximum of 1.0.
        """
        increment = max(0, prior_hits - 1) * self.escalate_per_hit
        score = self.escalated_score + increment
        return min(1.0, max(0.0, round(score, 3)))

    async def analyze(self, request_context: dict) -> dict:
        """
        Analyze an incoming HTTP request context for honeypot traps and prior offenders.

        Args:
            request_context: Dictionary containing request metadata (path, client_ip, headers, etc.).

        Returns:
            Dictionary matching:
            {
                "score": float,
                "blocked": bool,
                "reason": str,
                "is_honeypot_hit": bool,
                "trap_path": str,
                "prior_hits": int
            }
        """
        client_ip = self._extract_client_ip(request_context)
        raw_path = self._extract_path(request_context)
        timestamp = (
            request_context.get("timestamp")
            if isinstance(request_context, dict)
            else getattr(request_context, "timestamp", None)
        )

        # Check explicit whitelist
        if client_ip in self.whitelisted_ips:
            return {
                "score": 0.0,
                "blocked": False,
                "reason": f"IP {client_ip} is explicitly whitelisted",
                "is_honeypot_hit": False,
                "trap_path": "",
                "prior_hits": 0,
            }

        matched_trap = self._match_honeypot(raw_path)
        is_hit = matched_trap is not None

        async with self._lock:
            prior_hits = self.trap_db.get_hit_count(client_ip)

            if is_hit:
                # Record this honeypot access in the trap database
                self.trap_db.record_hit(client_ip, matched_trap, timestamp)

        if is_hit:
            score = self.honeypot_score
            blocked = score >= self.block_threshold
            trap_path = matched_trap
            if prior_hits == 0:
                reason = f"Honeypot path accessed: {trap_path}"
            else:
                reason = f"Honeypot path accessed: {trap_path} (repeat offender with {prior_hits} prior hits)"
        elif prior_hits > 0:
            score = self._calculate_escalated_score(prior_hits)
            blocked = score >= self.block_threshold
            trap_path = ""
            reason = f"IP {client_ip} previously trapped in honeypot ({prior_hits} prior hits); threat score escalated"
        else:
            score = 0.0
            blocked = False
            trap_path = ""
            reason = "Clean request: no honeypot traps hit"

        return {
            "score": float(score),
            "blocked": bool(blocked),
            "reason": str(reason),
            "is_honeypot_hit": bool(is_hit),
            "trap_path": str(trap_path),
            "prior_hits": int(prior_hits),
        }

    async def get_trapped_ips(self) -> list:
        """
        Return a list of all trapped IPs and their complete hit history.
        Each entry contains ip, hit_count, paths, first_seen, and last_seen.
        """
        async with self._lock:
            return self.trap_db.get_trapped_ips()

    async def reset_ip(self, ip: str) -> bool:
        """
        Whitelist/reset a trapped IP address by removing it from the trap database.
        Returns True if the IP was found and reset, False otherwise.
        """
        clean_ip = str(ip).strip()
        async with self._lock:
            return self.trap_db.reset_ip(clean_ip)
