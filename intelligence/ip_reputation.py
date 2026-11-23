"""IP reputation and geolocation checker for AegisWAF."""

from __future__ import annotations

import asyncio
import ipaddress
import math
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

VALID_CATEGORIES: tuple[str, ...] = (
    "tor_exit",
    "vpn",
    "datacenter",
    "scanner",
    "botnet",
    "proxy",
)

CATEGORY_BASE_SCORES: dict[str, float] = {
    "botnet": 0.90,
    "tor_exit": 0.75,
    "scanner": 0.70,
    "proxy": 0.45,
    "vpn": 0.30,
    "datacenter": 0.20,
}

# 50 hardcoded example Tor exit node IPs (globally routable synthetic examples)
TOR_EXIT_IPS: frozenset[str] = frozenset(
    {
        "185.220.101.1", "185.220.101.2", "185.220.101.3", "185.220.101.4", "185.220.101.5",
        "185.220.101.6", "185.220.101.7", "185.220.101.8", "185.220.101.9", "185.220.101.10",
        "185.220.101.11", "185.220.101.12", "185.220.101.13", "185.220.101.14", "185.220.101.15",
        "185.220.101.16", "185.220.101.17", "185.220.101.18", "185.220.101.19", "185.220.101.20",
        "185.220.102.1", "185.220.102.2", "185.220.102.3", "185.220.102.4", "185.220.102.5",
        "185.220.102.6", "185.220.102.7", "185.220.102.8", "185.220.102.9", "185.220.102.10",
        "199.249.230.1", "199.249.230.2", "199.249.230.3", "199.249.230.4", "199.249.230.5",
        "199.249.230.6", "199.249.230.7", "199.249.230.8", "199.249.230.9", "199.249.230.10",
        "171.25.193.1", "171.25.193.2", "171.25.193.3", "171.25.193.4", "171.25.193.5",
        "204.85.191.1", "204.85.191.2", "204.85.191.3", "204.85.191.4", "204.85.191.5",
    }
)

TOR_EXIT_NETWORKS: tuple[IPNetwork, ...] = (
    ipaddress.ip_network("185.220.100.0/24"),
    ipaddress.ip_network("199.249.231.0/24"),
    ipaddress.ip_network("171.25.194.0/24"),
    ipaddress.ip_network("2001:67c:289c::/48"),
)

SCANNER_IPS: frozenset[str] = frozenset(
    {
        "45.155.205.11",
        "45.155.205.42",
        "45.155.205.99",
        "89.248.165.14",
        "89.248.165.77",
        "91.240.118.25",
        "193.142.146.33",
        "194.26.135.88",
        "195.54.160.121",
        "212.102.40.66",
    }
)

SCANNER_NETWORKS: tuple[IPNetwork, ...] = (
    ipaddress.ip_network("45.155.205.0/24"),
    ipaddress.ip_network("89.248.165.0/24"),
    ipaddress.ip_network("193.142.146.0/24"),
)

BOTNET_NETWORKS: tuple[IPNetwork, ...] = (
    ipaddress.ip_network("45.148.10.0/24"),
    ipaddress.ip_network("91.215.85.0/24"),
    ipaddress.ip_network("185.244.25.0/24"),
)

VPN_NETWORKS: tuple[IPNetwork, ...] = (
    ipaddress.ip_network("146.70.0.0/16"),
    ipaddress.ip_network("185.156.172.0/22"),
    ipaddress.ip_network("198.251.80.0/20"),
)

PROXY_NETWORKS: tuple[IPNetwork, ...] = (
    ipaddress.ip_network("103.152.112.0/22"),
    ipaddress.ip_network("185.199.228.0/22"),
)

DATACENTER_NETWORKS: tuple[IPNetwork, ...] = (
    ipaddress.ip_network("20.0.0.0/11"),
    ipaddress.ip_network("34.64.0.0/10"),
    ipaddress.ip_network("35.184.0.0/13"),
    ipaddress.ip_network("51.15.0.0/16"),
    ipaddress.ip_network("52.0.0.0/11"),
    ipaddress.ip_network("54.144.0.0/12"),
    ipaddress.ip_network("104.16.0.0/12"),
    ipaddress.ip_network("134.209.0.0/16"),
    ipaddress.ip_network("159.89.0.0/16"),
    ipaddress.ip_network("167.99.0.0/16"),
    ipaddress.ip_network("2600:1900::/32"),
)

# Example prefix-to-geolocation/ASN/ISP metadata table
GEO_PREFIX_TABLE: tuple[tuple[IPNetwork, str, str, str], ...] = (
    (ipaddress.ip_network("1.1.1.0/24"), "AU", "AS13335", "Cloudflare, Inc."),
    (ipaddress.ip_network("8.8.8.0/24"), "US", "AS15169", "Google LLC"),
    (ipaddress.ip_network("20.0.0.0/11"), "US", "AS8075", "Microsoft Corporation"),
    (ipaddress.ip_network("34.64.0.0/10"), "US", "AS396982", "Google Cloud"),
    (ipaddress.ip_network("35.184.0.0/13"), "US", "AS15169", "Google Cloud"),
    (ipaddress.ip_network("45.148.10.0/24"), "NL", "AS49981", "WorldStream Example Net"),
    (ipaddress.ip_network("45.155.205.0/24"), "NL", "AS202425", "Scanner Example Net"),
    (ipaddress.ip_network("51.15.0.0/16"), "FR", "AS12876", "Scaleway S.A.S."),
    (ipaddress.ip_network("52.0.0.0/11"), "US", "AS14618", "Amazon.com, Inc."),
    (ipaddress.ip_network("54.144.0.0/12"), "US", "AS14618", "Amazon.com, Inc."),
    (ipaddress.ip_network("89.248.165.0/24"), "NL", "AS202425", "Quasi Networks Example"),
    (ipaddress.ip_network("91.215.85.0/24"), "DE", "AS208091", "Bulletproof Example Host"),
    (ipaddress.ip_network("103.152.112.0/22"), "SG", "AS138915", "APAC Proxy Example"),
    (ipaddress.ip_network("104.16.0.0/12"), "US", "AS13335", "Cloudflare, Inc."),
    (ipaddress.ip_network("134.209.0.0/16"), "US", "AS14061", "DigitalOcean, LLC"),
    (ipaddress.ip_network("146.70.0.0/16"), "CH", "AS9009", "M247 VPN Example"),
    (ipaddress.ip_network("159.89.0.0/16"), "US", "AS14061", "DigitalOcean, LLC"),
    (ipaddress.ip_network("167.99.0.0/16"), "US", "AS14061", "DigitalOcean, LLC"),
    (ipaddress.ip_network("171.25.193.0/24"), "SE", "AS198093", "Foreningen Tor Exit Example"),
    (ipaddress.ip_network("171.25.194.0/24"), "SE", "AS198093", "Foreningen Tor Exit Example"),
    (ipaddress.ip_network("185.156.172.0/22"), "DE", "AS206092", "Privacy VPN Example"),
    (ipaddress.ip_network("185.199.228.0/22"), "GB", "AS205100", "UK Proxy Example"),
    (ipaddress.ip_network("185.220.100.0/22"), "DE", "AS205100", "Tor Exit Relay Example"),
    (ipaddress.ip_network("185.244.25.0/24"), "RO", "AS208600", "Botnet C2 Example"),
    (ipaddress.ip_network("193.142.146.0/24"), "NL", "AS209588", "Automated Scanner Example"),
    (ipaddress.ip_network("198.251.80.0/20"), "LU", "AS53667", "FranTech VPN Example"),
    (ipaddress.ip_network("199.249.230.0/23"), "US", "AS397143", "Emerald Onion Tor Example"),
    (ipaddress.ip_network("204.85.191.0/24"), "US", "AS53667", "Tor Exit Node Example"),
    (ipaddress.ip_network("2001:67c:289c::/48"), "DE", "AS205100", "IPv6 Tor Exit Example"),
    (ipaddress.ip_network("2600:1900::/32"), "US", "AS396982", "Google Cloud IPv6"),
)


@dataclass
class ReputationRecord:
    """Reputation and geolocation profile for a single IP address."""

    ip: str
    reputation_score: float = 0.0
    categories: list[str] = field(default_factory=list)
    country_code: str = "XX"
    asn: str = "AS0"
    isp: str = "Unknown"
    is_private: bool = False
    threat_history: deque[dict[str, Any]] = field(
        default_factory=lambda: deque(maxlen=100)
    )
    first_seen: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    last_seen: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


def _parse_ip(ip: str) -> IPAddress:
    """Parse and normalize an IP address, unwrapping IPv4-mapped IPv6 addresses."""
    addr = ipaddress.ip_address(ip.strip())
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    return addr


def _is_non_public(addr: IPAddress) -> bool:
    """Return True if the address is private, loopback, link-local, or reserved."""
    return (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


class IPReputationChecker:
    """In-memory IP reputation, classification, and geolocation checker for AegisWAF."""

    DECAY_RATE_PER_HOUR: float = 0.01
    RECENT_THREAT_WINDOW: timedelta = timedelta(hours=1)

    def __init__(
        self,
        decay_rate_per_hour: float = DECAY_RATE_PER_HOUR,
        recent_threat_window: timedelta = RECENT_THREAT_WINDOW,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        if decay_rate_per_hour < 0.0:
            raise ValueError("decay_rate_per_hour must be non-negative")
        self.reputation_db: dict[str, ReputationRecord] = {}
        self._last_decay: dict[str, datetime] = {}
        self._decay_rate_per_hour = float(decay_rate_per_hour)
        self._recent_threat_window = recent_threat_window
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._lock = asyncio.Lock()

    def is_tor_exit(self, ip: str) -> bool:
        """Check whether an IP matches the known Tor exit node list or ranges."""
        try:
            addr = _parse_ip(ip)
        except ValueError:
            return False

        if str(addr) in TOR_EXIT_IPS:
            return True
        return any(addr in net for net in TOR_EXIT_NETWORKS if addr.version == net.version)

    def classify_ip(self, ip: str) -> list[str]:
        """Classify an IP address into threat and network categories using ipaddress."""
        addr = _parse_ip(ip)
        if _is_non_public(addr):
            return ["private"]

        norm_ip = str(addr)
        categories: list[str] = []

        if self.is_tor_exit(norm_ip):
            categories.append("tor_exit")
        if norm_ip in SCANNER_IPS or any(
            addr in net for net in SCANNER_NETWORKS if addr.version == net.version
        ):
            categories.append("scanner")
        if any(addr in net for net in BOTNET_NETWORKS if addr.version == net.version):
            categories.append("botnet")
        if any(addr in net for net in DATACENTER_NETWORKS if addr.version == net.version):
            categories.append("datacenter")
        if any(addr in net for net in VPN_NETWORKS if addr.version == net.version):
            categories.append("vpn")
        if any(addr in net for net in PROXY_NETWORKS if addr.version == net.version):
            categories.append("proxy")

        return categories

    async def check(self, ip: str) -> ReputationRecord:
        """Look up an IP reputation record, creating and classifying it if new."""
        addr = _parse_ip(ip)
        norm_ip = str(addr)

        async with self._lock:
            now = self._clock()
            record = self.reputation_db.get(norm_ip)
            if record is None:
                record = self._create_record(addr, now)
                self.reputation_db[norm_ip] = record
                self._last_decay[norm_ip] = now
                return record

            self._apply_decay(record, now)
            record.last_seen = now
            return record

    async def report_threat(
        self, ip: str, threat_type: str, score: float
    ) -> ReputationRecord:
        """Record a threat observation for an IP and update its reputation score."""
        if math.isnan(score):
            raise ValueError("score must be a valid number")
        clamped_score = max(0.0, min(1.0, float(score)))
        addr = _parse_ip(ip)
        norm_ip = str(addr)

        async with self._lock:
            now = self._clock()
            record = self.reputation_db.get(norm_ip)
            if record is None:
                record = self._create_record(addr, now)
                self.reputation_db[norm_ip] = record
                self._last_decay[norm_ip] = now
            else:
                self._apply_decay(record, now)

            record.threat_history.append(
                {
                    "threat_type": threat_type,
                    "score": clamped_score,
                    "timestamp": now,
                }
            )
            record.last_seen = now
            self._last_decay[norm_ip] = now

            if record.is_private:
                record.reputation_score = 0.0
                return record

            if threat_type in VALID_CATEGORIES and threat_type not in record.categories:
                record.categories.append(threat_type)

            current = record.reputation_score
            combined = max(current, clamped_score) + 0.1 * min(current, clamped_score)
            record.reputation_score = round(min(1.0, combined), 6)
            return record

    async def get_top_threats(self, n: int = 10) -> list[ReputationRecord]:
        """Return the top n IP records sorted by reputation_score descending."""
        if n <= 0:
            return []

        async with self._lock:
            now = self._clock()
            for record in self.reputation_db.values():
                self._apply_decay(record, now)

            threats = [
                record
                for record in self.reputation_db.values()
                if record.reputation_score > 0.0
            ]
            threats.sort(
                key=lambda r: (r.reputation_score, r.last_seen),
                reverse=True,
            )
            return threats[:n]

    def _create_record(self, addr: IPAddress, now: datetime) -> ReputationRecord:
        """Build a new ReputationRecord with initial classification and geo metadata."""
        norm_ip = str(addr)
        is_private = _is_non_public(addr)
        categories = self.classify_ip(norm_ip)
        country_code, asn, isp = self._lookup_geo(addr, is_private)

        if is_private:
            initial_score = 0.0
        else:
            initial_score = self._initial_score_from_categories(categories)

        return ReputationRecord(
            ip=norm_ip,
            reputation_score=initial_score,
            categories=categories,
            country_code=country_code,
            asn=asn,
            isp=isp,
            is_private=is_private,
            first_seen=now,
            last_seen=now,
        )

    @staticmethod
    def _initial_score_from_categories(categories: list[str]) -> float:
        """Compute baseline reputation score from static IP categories."""
        scores = [CATEGORY_BASE_SCORES[cat] for cat in categories if cat in CATEGORY_BASE_SCORES]
        if not scores:
            return 0.0
        base = max(scores)
        bonus = 0.05 * (len(scores) - 1)
        return round(min(1.0, base + bonus), 6)

    @staticmethod
    def _lookup_geo(addr: IPAddress, is_private: bool) -> tuple[str, str, str]:
        """Resolve country_code, ASN, and ISP from the in-memory prefix table."""
        if is_private:
            return ("ZZ", "AS0", "Private/Reserved Network")

        for network, country_code, asn, isp in GEO_PREFIX_TABLE:
            if addr.version == network.version and addr in network:
                return (country_code, asn, isp)

        return ("XX", "AS0", "Unknown")

    def _apply_decay(self, record: ReputationRecord, now: datetime) -> None:
        """Decay reputation_score by 0.01/hour when no recent threats are present."""
        if record.is_private:
            record.reputation_score = 0.0
            self._last_decay[record.ip] = now
            return

        if record.reputation_score <= 0.0:
            record.reputation_score = 0.0
            self._last_decay[record.ip] = now
            return

        last_threat_at = (
            record.threat_history[-1]["timestamp"]
            if record.threat_history
            else record.first_seen
        )
        if (now - last_threat_at) < self._recent_threat_window:
            return

        decay_anchor = min(
            self._last_decay.get(record.ip, record.last_seen),
            record.last_seen,
        )
        elapsed_hours = max(0.0, (now - decay_anchor).total_seconds() / 3600.0)
        if elapsed_hours <= 0.0:
            return

        decay_amount = elapsed_hours * self._decay_rate_per_hour
        record.reputation_score = round(max(0.0, record.reputation_score - decay_amount), 6)
        self._last_decay[record.ip] = now
