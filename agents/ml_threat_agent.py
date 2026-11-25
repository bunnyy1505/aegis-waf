"""Pure-Python ensemble machine learning threat scoring agent for a WAF.

Provides zero-dependency statistical and linear-model threat detection across
three complementary scorers executed concurrently:

1. :class:`EntropyClassifier`: Detects obfuscated/encoded payloads via Shannon entropy.
2. :class:`NgramAnomalyScorer`: Measures character 3-gram cosine distance from a
   preloaded 50-sample clean-traffic baseline.
3. :class:`FeatureVectorScorer`: Extracts 18 structural/lexical HTTP features and
   applies a weighted linear classifier with online perceptron feedback.
"""

from __future__ import annotations

import asyncio
import json
import logging
import math
import re
import uuid
from collections import Counter, OrderedDict, defaultdict
from dataclasses import dataclass, field
from typing import Any, Mapping, Optional, Sequence
from urllib.parse import parse_qsl, urlsplit

logger = logging.getLogger(__name__)

# Preloaded 50 clean HTTP request samples (path + query/body representations)
# used to establish the baseline character 3-gram frequency distribution.
DEFAULT_NORMAL_TRAFFIC_SAMPLES: tuple[str, ...] = (
    "/api/v1/health",
    "/api/v1/status",
    "/api/v1/users/profile",
    "/api/v1/users/1042/settings",
    "/api/v1/products?category=electronics&page=1&limit=20",
    "/api/v1/products?category=books&sort=price_asc&in_stock=true",
    "/api/v1/products/89312/reviews?page=2",
    "/api/v1/orders?status=completed&year=2026",
    "/api/v1/orders/55190/tracking",
    "/api/v1/cart/items",
    "/api/v1/search?q=wireless+headphones&page=1",
    "/api/v1/search?q=running+shoes&size=10&color=blue",
    "/api/v1/notifications?unread=true&limit=10",
    "/api/v1/billing/invoices?month=10&year=2026",
    "/api/v1/auth/session",
    "/api/v1/auth/refresh",
    "/api/v1/dashboard/summary?range=7d",
    "/api/v1/analytics/metrics?interval=daily&metric=visits",
    "/api/v1/teams/engineering/members",
    "/api/v1/projects/web-portal/tasks?status=open",
    "/api/v1/comments?post_id=412&limit=25",
    "/api/v1/categories/home-kitchen",
    "/api/v1/docs/getting-started",
    "/api/v1/support/tickets?state=pending",
    "/api/v1/preferences/locale",
    "/static/css/main.css",
    "/static/js/app.bundle.js",
    "/assets/images/logo.png",
    "/favicon.ico",
    "/robots.txt",
    '/api/v1/auth/login {"email": "alice.smith@example.com", "remember": true}',
    '/api/v1/users/profile {"display_name": "Alice Smith", "timezone": "UTC"}',
    '/api/v1/cart/items {"product_id": 4021, "quantity": 2}',
    '/api/v1/orders {"shipping_method": "standard", "currency": "USD", "items": [{"id": 12, "qty": 1}]}',
    '/api/v1/comments {"post_id": 412, "body": "Thanks for sharing this helpful update."}',
    '/api/v1/support/tickets {"subject": "Billing question", "priority": "normal"}',
    '/api/v1/projects/web-portal/tasks {"title": "Update landing page copy", "assignee": "bob"}',
    '/api/v1/preferences/notifications {"email_digest": true, "sms_alerts": false}',
    '/api/v1/newsletter/subscribe {"email": "user@company.org", "plan": "weekly"}',
    '/api/v1/feedback {"rating": 5, "comment": "Fast checkout experience and clear layout."}',
    "/api/v1/users?role=member&active=true&offset=40",
    "/api/v1/inventory/warehouse-east?sku=SKU-9021",
    "/api/v1/reports/monthly?format=json&department=sales",
    "/api/v1/webhooks/stripe/events",
    "/api/v1/integrations/slack/status",
    "/api/v1/tags?prefix=cloud&limit=15",
    "/api/v1/bookmarks?folder=reading&sort=recent",
    "/api/v1/calendar/events?start=2026-11-01&end=2026-11-30",
    "/api/v1/messages/inbox?folder=primary&page=1",
    "/api/v1/checkout/shipping-rates?country=US&postal_code=94107",
)

FEATURE_NAMES: tuple[str, ...] = (
    "body_length",
    "special_char_ratio",
    "digit_ratio",
    "uppercase_ratio",
    "url_encode_percent",
    "json_depth",
    "header_count",
    "path_depth",
    "query_param_count",
    "semicolon_count",
    "quote_count",
    "angle_bracket_count",
    "null_byte_present",
    "long_token_ratio",
    "repeated_chars_ratio",
    "avg_word_length",
    "http_method_risk",
    "content_type_risk",
)

_DEFAULT_FEATURE_WEIGHTS: dict[str, float] = {
    "body_length": 0.45,
    "special_char_ratio": 2.20,
    "digit_ratio": 0.35,
    "uppercase_ratio": 0.85,
    "url_encode_percent": 2.60,
    "json_depth": 1.25,
    "header_count": 0.30,
    "path_depth": 0.80,
    "query_param_count": 0.70,
    "semicolon_count": 2.30,
    "quote_count": 1.40,
    "angle_bracket_count": 3.20,
    "null_byte_present": 3.50,
    "long_token_ratio": 1.85,
    "repeated_chars_ratio": 1.50,
    "avg_word_length": 0.80,
    "http_method_risk": 1.40,
    "content_type_risk": 1.30,
}

_METHOD_RISK_MAP: dict[str, float] = {
    "GET": 0.05,
    "HEAD": 0.05,
    "OPTIONS": 0.15,
    "POST": 0.25,
    "PUT": 0.35,
    "PATCH": 0.30,
    "DELETE": 0.50,
    "PROPFIND": 0.75,
    "MKCOL": 0.80,
    "COPY": 0.75,
    "MOVE": 0.75,
    "CONNECT": 0.90,
    "TRACE": 0.95,
    "TRACK": 0.95,
    "DEBUG": 1.00,
}

_CONTENT_TYPE_RISK_MAP: dict[str, float] = {
    "application/json": 0.10,
    "application/problem+json": 0.10,
    "text/plain": 0.15,
    "application/x-www-form-urlencoded": 0.25,
    "multipart/form-data": 0.30,
    "application/graphql": 0.35,
    "text/html": 0.60,
    "application/xml": 0.65,
    "text/xml": 0.65,
    "application/soap+xml": 0.70,
    "application/x-yaml": 0.65,
    "text/yaml": 0.65,
    "application/octet-stream": 0.75,
    "application/x-httpd-php": 0.95,
    "application/x-sh": 0.95,
    "application/x-msdownload": 0.95,
    "application/x-java-serialized-object": 0.95,
}

_URL_ENCODE_RE = re.compile(r"%[0-9a-fA-F]{2}")
_TOKEN_SPLIT_RE = re.compile(r"[\s/&=?+,;:]+")
_REPEATED_RUN_RE = re.compile(r"(.)\1{2,}", re.DOTALL)


def _clamp(value: float, low: float = 0.0, high: float = 1.0) -> float:
    return max(low, min(high, value))


def _sigmoid(z: float) -> float:
    if z >= 0.0:
        exp_neg = math.exp(-min(z, 60.0))
        return 1.0 / (1.0 + exp_neg)
    exp_pos = math.exp(max(z, -60.0))
    return exp_pos / (1.0 + exp_pos)


def _coerce_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", errors="replace")
    if isinstance(value, (dict, list, tuple)):
        try:
            return json.dumps(value, separators=(",", ":"), ensure_ascii=False)
        except (TypeError, ValueError):
            return str(value)
    return str(value)


@dataclass
class _RequestParts:
    method: str
    full_path: str
    path_only: str
    query_str: str
    headers: dict[str, str]
    content_type: str
    body: str


def _extract_request_parts(ctx: Mapping[str, Any]) -> _RequestParts:
    """Normalize a WAF request context mapping into canonical request components."""
    method = str(ctx.get("method") or "GET").strip().upper()
    raw_path = _coerce_text(ctx.get("path") or ctx.get("uri") or ctx.get("url") or "/")

    parsed = urlsplit(raw_path)
    path_only = parsed.path or "/"
    query_str = parsed.query

    extra_query = ctx.get("query") or ctx.get("query_string")
    if extra_query:
        extra_query_str = _coerce_text(extra_query).lstrip("?")
        if extra_query_str:
            query_str = f"{query_str}&{extra_query_str}" if query_str else extra_query_str

    raw_params = ctx.get("query_params") or ctx.get("params")
    if isinstance(raw_params, Mapping) and raw_params and not query_str:
        query_str = "&".join(f"{k}={v}" for k, v in raw_params.items())

    raw_headers = ctx.get("headers")
    headers: dict[str, str] = {}
    if isinstance(raw_headers, Mapping):
        headers = {str(k).lower(): _coerce_text(v) for k, v in raw_headers.items()}

    content_type = _coerce_text(ctx.get("content_type") or headers.get("content-type") or "")
    body = _coerce_text(ctx.get("body"))
    full_path = f"{path_only}?{query_str}" if query_str else path_only
    return _RequestParts(
        method=method,
        full_path=full_path,
        path_only=path_only,
        query_str=query_str,
        headers=headers,
        content_type=content_type,
        body=body,
    )


@dataclass
class EntropyConfig:
    """Configuration for :class:`EntropyClassifier`."""

    threshold: float = 4.5
    steepness: float = 2.0
    min_length: int = 8


@dataclass
class NgramConfig:
    """Configuration for :class:`NgramAnomalyScorer`."""

    n: int = 3
    use_boundary_markers: bool = True
    case_sensitive: bool = False
    baseline_samples: tuple[str, ...] = DEFAULT_NORMAL_TRAFFIC_SAMPLES


@dataclass
class FeatureScorerConfig:
    """Configuration for :class:`FeatureVectorScorer`."""

    learning_rate: float = 0.01
    long_token_threshold: int = 24
    repeated_run_threshold: int = 3
    max_body_inspect_chars: int = 65536
    bias: float = -3.40
    weights: dict[str, float] = field(default_factory=lambda: dict(_DEFAULT_FEATURE_WEIGHTS))


@dataclass
class MLThreatConfig:
    """Top-level configuration for :class:`MLThreatAgent`."""

    block_threshold: float = 0.60
    entropy_weight: float = 0.25
    ngram_weight: float = 0.35
    feature_weight: float = 0.40
    feedback_cache_size: int = 10000
    entropy: EntropyConfig = field(default_factory=EntropyConfig)
    ngram: NgramConfig = field(default_factory=NgramConfig)
    features: FeatureScorerConfig = field(default_factory=FeatureScorerConfig)


class EntropyClassifier:
    """Computes Shannon entropy of request path+body to detect obfuscated payloads.

    Payloads with Shannon entropy exceeding ``config.threshold`` (default ``4.5``
    bits/char) receive an elevated score via a logistic activation function, with
    length damping below ``config.min_length`` to avoid false positives on short URIs.
    """

    def __init__(self, config: Optional[EntropyConfig] = None) -> None:
        self.config = config or EntropyConfig()

    @staticmethod
    def shannon_entropy(text: str) -> float:
        """Compute Shannon entropy in bits per character for ``text``."""
        if not text:
            return 0.0
        length = len(text)
        counts = Counter(text)
        entropy = 0.0
        for count in counts.values():
            prob = count / length
            entropy -= prob * math.log2(prob)
        return entropy

    def score_text(self, text: str) -> tuple[float, float]:
        """Return ``(normalized_score, raw_entropy_bits)`` for ``text``."""
        if not text:
            return 0.0, 0.0
        entropy = self.shannon_entropy(text)
        raw_score = _sigmoid(self.config.steepness * (entropy - self.config.threshold))
        length_factor = min(1.0, len(text) / max(1, self.config.min_length))
        return _clamp(raw_score * length_factor), entropy

    def score(self, path: str, body: str) -> float:
        """Score combined request ``path`` and ``body`` entropy in ``[0.0, 1.0]``."""
        score, _ = self.score_text(f"{path}{body}")
        return score


class NgramAnomalyScorer:
    """Scores request payloads by cosine distance from a normal-traffic 3-gram baseline.

    Learns a character n-gram frequency distribution from clean traffic samples
    (preloaded with 50 normal HTTP request representations) and scores incoming
    requests by ``1.0 - cosine_similarity(request, baseline)``.
    """

    def __init__(self, config: Optional[NgramConfig] = None) -> None:
        self.config = config or NgramConfig()
        self._baseline: dict[str, float] = {}
        self._baseline_norm: float = 0.0
        if self.config.baseline_samples:
            self.fit(self.config.baseline_samples)

    def _extract_ngrams(self, text: str) -> Counter[str]:
        if not text:
            return Counter()
        normalized = text if self.config.case_sensitive else text.lower()
        if self.config.use_boundary_markers:
            normalized = f"^{normalized}$"
        n = max(1, self.config.n)
        if len(normalized) < n:
            return Counter({normalized: 1})
        return Counter(normalized[i : i + n] for i in range(len(normalized) - n + 1))

    def fit(self, samples: Sequence[str]) -> None:
        """Build the baseline n-gram frequency distribution from clean traffic samples."""
        baseline: defaultdict[str, float] = defaultdict(float)
        for sample in samples:
            ngrams = self._extract_ngrams(sample)
            total = sum(ngrams.values())
            if total <= 0:
                continue
            for gram, count in ngrams.items():
                baseline[gram] += count / total
        self._baseline = dict(baseline)
        self._baseline_norm = math.sqrt(sum(v * v for v in self._baseline.values()))

    def score_text(self, text: str) -> float:
        """Return cosine distance in ``[0.0, 1.0]`` between ``text`` and baseline."""
        if not text or self._baseline_norm == 0.0:
            return 0.0
        req_ngrams = self._extract_ngrams(text)
        if not req_ngrams:
            return 0.0
        req_norm = math.sqrt(sum(c * c for c in req_ngrams.values()))
        if req_norm == 0.0:
            return 0.0
        dot = sum(count * self._baseline.get(gram, 0.0) for gram, count in req_ngrams.items())
        cosine_sim = _clamp(dot / (req_norm * self._baseline_norm))
        return _clamp(1.0 - cosine_sim)

    def score(self, path: str, body: str) -> float:
        """Score combined request ``path`` and ``body`` n-gram anomaly in ``[0.0, 1.0]``."""
        combined = f"{path} {body}".strip() if body else path
        return self.score_text(combined)


class FeatureVectorScorer:
    """Extracts 18 structural/lexical WAF features and applies a linear classifier.

    Supports online perceptron-style weight updates via :meth:`update_weights`
    on normalized feature values to maintain numerical stability.
    """

    def __init__(self, config: Optional[FeatureScorerConfig] = None) -> None:
        self.config = config or FeatureScorerConfig()
        for name in FEATURE_NAMES:
            self.config.weights.setdefault(name, _DEFAULT_FEATURE_WEIGHTS[name])

    @staticmethod
    def _compute_json_depth(body: str, content_type: str) -> int:
        stripped = body.lstrip()
        if not stripped:
            return 0
        looks_json = "json" in content_type.lower() or stripped[0] in "{["
        if not looks_json:
            return 0
        try:
            parsed = json.loads(body)
        except (ValueError, RecursionError):
            depth = 0
            max_depth = 0
            in_string = False
            escaped = False
            for ch in stripped:
                if escaped:
                    escaped = False
                    continue
                if ch == "\\" and in_string:
                    escaped = True
                    continue
                if ch == '"':
                    in_string = not in_string
                    continue
                if not in_string:
                    if ch in "{[":
                        depth += 1
                        if depth > max_depth:
                            max_depth = depth
                    elif ch in "}]" and depth > 0:
                        depth -= 1
            return max_depth

        if not isinstance(parsed, (dict, list)):
            return 0
        max_depth = 0
        stack: list[tuple[Any, int]] = [(parsed, 1)]
        while stack:
            node, depth = stack.pop()
            if depth > max_depth:
                max_depth = depth
            if isinstance(node, dict):
                for val in node.values():
                    if isinstance(val, (dict, list)):
                        stack.append((val, depth + 1))
            elif isinstance(node, list):
                for item in node:
                    if isinstance(item, (dict, list)):
                        stack.append((item, depth + 1))
        return max_depth

    @staticmethod
    def _http_method_risk(method: str) -> float:
        return _METHOD_RISK_MAP.get(method.upper(), 0.85)

    @staticmethod
    def _content_type_risk(content_type: str, body_length: int) -> float:
        if not content_type:
            return 0.05 if body_length == 0 else 0.45
        media_type = content_type.split(";", 1)[0].strip().lower()
        if media_type in _CONTENT_TYPE_RISK_MAP:
            return _CONTENT_TYPE_RISK_MAP[media_type]
        if "xml" in media_type or "html" in media_type:
            return 0.65
        if "json" in media_type:
            return 0.10
        if media_type.startswith("text/"):
            return 0.20
        return 0.55

    def extract_features(self, ctx: Mapping[str, Any]) -> dict[str, float]:
        """Extract the 18 numerical WAF features from a request context mapping."""
        parts = _extract_request_parts(ctx)
        raw_body_len = len(parts.body)
        inspected_body = parts.body[: self.config.max_body_inspect_chars]
        combined = (
            f"{parts.full_path} {inspected_body}".strip()
            if inspected_body
            else parts.full_path
        )
        total_len = len(combined)

        if total_len > 0:
            special_count = sum(
                1 for ch in combined if not ch.isalnum() and not ch.isspace()
            )
            digit_count = sum(1 for ch in combined if ch.isdigit())
            upper_count = sum(1 for ch in combined if ch.isupper())
            special_char_ratio = special_count / total_len
            digit_ratio = digit_count / total_len
            uppercase_ratio = upper_count / total_len
            pct_matches = len(_URL_ENCODE_RE.findall(combined))
            url_encode_percent = min(100.0, (pct_matches * 3.0 / total_len) * 100.0)
            repeated_chars = sum(
                m.end() - m.start()
                for m in _REPEATED_RUN_RE.finditer(combined)
                if (m.end() - m.start()) >= self.config.repeated_run_threshold
            )
            repeated_chars_ratio = repeated_chars / total_len
        else:
            special_char_ratio = 0.0
            digit_ratio = 0.0
            uppercase_ratio = 0.0
            url_encode_percent = 0.0
            repeated_chars_ratio = 0.0

        tokens = [tok for tok in _TOKEN_SPLIT_RE.split(combined) if tok]
        if tokens:
            long_tokens = sum(
                1 for tok in tokens if len(tok) >= self.config.long_token_threshold
            )
            long_token_ratio = long_tokens / len(tokens)
            avg_word_length = sum(len(tok) for tok in tokens) / len(tokens)
        else:
            long_token_ratio = 0.0
            avg_word_length = 0.0

        path_depth = float(len([seg for seg in parts.path_only.split("/") if seg]))
        query_params = (
            parse_qsl(parts.query_str, keep_blank_values=True) if parts.query_str else []
        )
        raw_param_map = ctx.get("query_params") or ctx.get("params")
        query_param_count = float(
            len(query_params)
            if query_params
            else (len(raw_param_map) if isinstance(raw_param_map, Mapping) else 0)
        )

        null_byte_present = (
            1.0 if ("\x00" in combined or "%00" in combined.lower()) else 0.0
        )

        return {
            "body_length": float(raw_body_len),
            "special_char_ratio": round(special_char_ratio, 6),
            "digit_ratio": round(digit_ratio, 6),
            "uppercase_ratio": round(uppercase_ratio, 6),
            "url_encode_percent": round(url_encode_percent, 6),
            "json_depth": float(
                self._compute_json_depth(inspected_body, parts.content_type)
            ),
            "header_count": float(len(parts.headers)),
            "path_depth": path_depth,
            "query_param_count": query_param_count,
            "semicolon_count": float(combined.count(";")),
            "quote_count": float(combined.count("'") + combined.count('"')),
            "angle_bracket_count": float(combined.count("<") + combined.count(">")),
            "null_byte_present": null_byte_present,
            "long_token_ratio": round(long_token_ratio, 6),
            "repeated_chars_ratio": round(repeated_chars_ratio, 6),
            "avg_word_length": round(avg_word_length, 6),
            "http_method_risk": self._http_method_risk(parts.method),
            "content_type_risk": self._content_type_risk(
                parts.content_type, raw_body_len
            ),
        }

    @staticmethod
    def normalize_features(features: Mapping[str, float]) -> dict[str, float]:
        """Scale raw feature values into ``[0.0, 1.0]`` for linear classification."""
        return {
            "body_length": min(1.0, math.log1p(max(0.0, features["body_length"])) / 11.0),
            "special_char_ratio": _clamp(features["special_char_ratio"]),
            "digit_ratio": _clamp(features["digit_ratio"]),
            "uppercase_ratio": _clamp(features["uppercase_ratio"]),
            "url_encode_percent": _clamp(features["url_encode_percent"] / 100.0),
            "json_depth": min(1.0, features["json_depth"] / 15.0),
            "header_count": min(1.0, features["header_count"] / 40.0),
            "path_depth": min(1.0, features["path_depth"] / 12.0),
            "query_param_count": min(1.0, features["query_param_count"] / 20.0),
            "semicolon_count": min(1.0, features["semicolon_count"] / 2.0),
            "quote_count": min(1.0, features["quote_count"] / 16.0),
            "angle_bracket_count": min(1.0, features["angle_bracket_count"] / 3.0),
            "null_byte_present": _clamp(features["null_byte_present"]),
            "long_token_ratio": _clamp(features["long_token_ratio"]),
            "repeated_chars_ratio": _clamp(features["repeated_chars_ratio"]),
            "avg_word_length": min(1.0, features["avg_word_length"] / 40.0),
            "http_method_risk": _clamp(features["http_method_risk"]),
            "content_type_risk": _clamp(features["content_type_risk"]),
        }

    def score_features(
        self,
        features: Mapping[str, float],
        weights_snapshot: Optional[Mapping[str, float]] = None,
        bias_snapshot: Optional[float] = None,
    ) -> float:
        """Compute sigmoid-activated linear classifier score in ``[0.0, 1.0]``."""
        norm = self.normalize_features(features)
        weights = weights_snapshot if weights_snapshot is not None else self.config.weights
        bias = bias_snapshot if bias_snapshot is not None else self.config.bias
        logit = bias + sum(weights.get(name, 0.0) * norm[name] for name in FEATURE_NAMES)
        return _clamp(_sigmoid(logit))

    def score(self, ctx: Mapping[str, Any]) -> tuple[float, dict[str, float]]:
        """Extract features from ``ctx`` and return ``(score, raw_features)``."""
        features = self.extract_features(ctx)
        return self.score_features(features), features

    def update_weights(
        self,
        features: Mapping[str, float],
        predicted_malicious: bool,
        was_malicious: bool,
    ) -> dict[str, float]:
        """Apply a perceptron-style weight update ``w += lr * (y - y_hat) * x``."""
        target = 1.0 if was_malicious else 0.0
        prediction = 1.0 if predicted_malicious else 0.0
        error = target - prediction
        if error == 0.0:
            return dict(self.config.weights)

        lr = self.config.learning_rate
        norm = self.normalize_features(features)
        for name in FEATURE_NAMES:
            self.config.weights[name] = self.config.weights.get(name, 0.0) + (
                lr * error * norm[name]
            )
        self.config.bias += lr * error
        return dict(self.config.weights)


@dataclass
class _AnalyzedRecord:
    features: dict[str, float]
    blocked: bool
    feedback_count: int = 0


class MLThreatAgent:
    """Pure-Python ensemble ML threat scorer for web application firewall inspection.

    Executes :class:`EntropyClassifier`, :class:`NgramAnomalyScorer`, and
    :class:`FeatureVectorScorer` concurrently via ``asyncio.gather``, blends their
    outputs with configurable weights, caches extracted feature vectors by
    ``request_id`` for online perceptron updates via :meth:`feedback`, and
    returns a structured verdict dictionary from :meth:`analyze`.
    """

    def __init__(self, config: Optional[MLThreatConfig] = None) -> None:
        self.config = config or MLThreatConfig()
        self.entropy_classifier = EntropyClassifier(self.config.entropy)
        self.ngram_scorer = NgramAnomalyScorer(self.config.ngram)
        self.feature_scorer = FeatureVectorScorer(self.config.features)
        self._lock = asyncio.Lock()
        self._history: OrderedDict[str, _AnalyzedRecord] = OrderedDict()

    async def _score_entropy(self, full_path: str, body: str) -> tuple[float, float]:
        return self.entropy_classifier.score_text(f"{full_path}{body}")

    async def _score_ngram(self, full_path: str, body: str) -> float:
        return self.ngram_scorer.score(full_path, body)

    async def _score_features(
        self,
        ctx: Mapping[str, Any],
        weights_snapshot: Mapping[str, float],
        bias_snapshot: float,
    ) -> tuple[float, dict[str, float]]:
        features = self.feature_scorer.extract_features(ctx)
        score = self.feature_scorer.score_features(
            features,
            weights_snapshot=weights_snapshot,
            bias_snapshot=bias_snapshot,
        )
        return score, features

    def _build_reason(
        self,
        blocked: bool,
        combined_score: float,
        entropy_score: float,
        entropy_bits: float,
        ngram_score: float,
        feature_score: float,
        features: Mapping[str, float],
    ) -> str:
        signals: list[str] = []
        if entropy_bits > self.config.entropy.threshold:
            signals.append(f"high payload entropy ({entropy_bits:.2f} bits/char)")
        if ngram_score >= 0.65:
            signals.append(f"anomalous 3-gram distribution (dist={ngram_score:.2f})")
        if feature_score >= 0.60:
            triggered: list[str] = []
            if features["null_byte_present"] > 0.0:
                triggered.append("null_byte_present")
            if features["angle_bracket_count"] > 0.0:
                triggered.append("angle_bracket_count")
            if features["quote_count"] > 0.0:
                triggered.append("quote_count")
            if features["semicolon_count"] > 0.0:
                triggered.append("semicolon_count")
            if features["url_encode_percent"] >= 10.0:
                triggered.append("url_encode_percent")
            if features["special_char_ratio"] >= 0.25:
                triggered.append("special_char_ratio")
            if features["long_token_ratio"] >= 0.25:
                triggered.append("long_token_ratio")
            if features["http_method_risk"] >= 0.70:
                triggered.append("http_method_risk")
            detail = f" [{', '.join(triggered)}]" if triggered else ""
            signals.append(f"elevated feature risk ({feature_score:.2f}){detail}")

        if blocked:
            detail_str = (
                "; ".join(signals)
                if signals
                else (
                    f"ensemble score {combined_score:.3f} exceeded threshold "
                    f"{self.config.block_threshold:.2f}"
                )
            )
            return f"Blocked: {detail_str}"
        if signals:
            return (
                f"Allowed (score={combined_score:.3f}): minor signals "
                f"({'; '.join(signals)})"
            )
        return (
            f"Allowed: normal traffic profile (entropy={entropy_score:.2f}, "
            f"ngram={ngram_score:.2f}, features={feature_score:.2f})"
        )

    def _record_request(
        self, request_id: str, features: dict[str, float], blocked: bool
    ) -> None:
        if request_id in self._history:
            self._history.move_to_end(request_id)
        self._history[request_id] = _AnalyzedRecord(features=features, blocked=blocked)
        while len(self._history) > self.config.feedback_cache_size:
            self._history.popitem(last=False)

    async def analyze(self, ctx: dict[str, Any]) -> dict[str, Any]:
        """Concurrently run all 3 scorers and return the ensemble threat verdict."""
        parts = _extract_request_parts(ctx)
        request_id = str(ctx.get("request_id") or ctx.get("id") or uuid.uuid4())

        async with self._lock:
            weights_snapshot = dict(self.feature_scorer.config.weights)
            bias_snapshot = self.feature_scorer.config.bias

        (entropy_score, entropy_bits), ngram_score, (feature_score, features) = (
            await asyncio.gather(
                self._score_entropy(parts.full_path, parts.body),
                self._score_ngram(parts.full_path, parts.body),
                self._score_features(ctx, weights_snapshot, bias_snapshot),
            )
        )

        w_entropy = max(0.0, self.config.entropy_weight)
        w_ngram = max(0.0, self.config.ngram_weight)
        w_feature = max(0.0, self.config.feature_weight)
        weight_sum = w_entropy + w_ngram + w_feature
        if weight_sum <= 0.0:
            w_entropy = w_ngram = w_feature = 1.0 / 3.0
        else:
            w_entropy /= weight_sum
            w_ngram /= weight_sum
            w_feature /= weight_sum

        combined_score = _clamp(
            w_entropy * entropy_score
            + w_ngram * ngram_score
            + w_feature * feature_score
        )
        blocked = combined_score >= self.config.block_threshold
        reason = self._build_reason(
            blocked=blocked,
            combined_score=combined_score,
            entropy_score=entropy_score,
            entropy_bits=entropy_bits,
            ngram_score=ngram_score,
            feature_score=feature_score,
            features=features,
        )

        async with self._lock:
            self._record_request(request_id, features, blocked)

        return {
            "score": round(combined_score, 6),
            "blocked": blocked,
            "reason": reason,
            "features": features,
            "sub_scores": {
                "entropy": round(entropy_score, 6),
                "ngram_anomaly": round(ngram_score, 6),
                "feature_vector": round(feature_score, 6),
            },
        }

    async def feedback(self, request_id: str, was_malicious: bool) -> bool:
        """Adjust feature weights via perceptron update (lr=0.01) under asyncio.Lock.

        Returns ``True`` if ``request_id`` was found in history and evaluated,
        or ``False`` if the ``request_id`` is unknown or evicted from cache.
        """
        async with self._lock:
            record = self._history.get(request_id)
            if record is None:
                logger.debug("Feedback ignored for unknown request_id=%s", request_id)
                return False

            if record.feedback_count == 0:
                predicted_malicious = record.blocked
            else:
                current_score = self.feature_scorer.score_features(record.features)
                predicted_malicious = current_score >= 0.5

            self.feature_scorer.update_weights(
                features=record.features,
                predicted_malicious=predicted_malicious,
                was_malicious=was_malicious,
            )
            record.feedback_count += 1
            return True
