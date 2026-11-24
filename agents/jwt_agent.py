from __future__ import annotations

import base64
import binascii
import json
import os
import re
import time
from collections.abc import Iterator
from http.cookies import SimpleCookie
from typing import Any
from urllib.parse import parse_qs, urlsplit


class JWTSecurityAgent:
    """Web application firewall security agent for inspecting JWT tokens."""

    TOKEN_KEYS: tuple[str, ...] = ("token", "jwt", "access_token")
    ASYMMETRIC_ALGS: frozenset[str] = frozenset(
        {
            "RS256",
            "RS384",
            "RS512",
            "ES256",
            "ES384",
            "ES512",
            "PS256",
            "PS384",
            "PS512",
            "EDDSA",
        }
    )
    SYMMETRIC_HINTS: tuple[str, ...] = (
        "hmac",
        "hs256",
        "hs384",
        "hs512",
        "symmetric",
        "shared_secret",
        "shared-secret",
        "secret",
        "public_key",
        "pubkey",
        ".pub",
        ".pem",
    )
    DEFAULT_SENSITIVE_PATHS: tuple[str, ...] = (
        "/admin",
        "/api/admin",
        "/auth",
        "/login",
        "/token",
        "/oauth",
        "/user",
        "/users",
        "/account",
        "/accounts",
        "/billing",
        "/payment",
        "/payments",
        "/transfer",
        "/settings",
        "/config",
        "/internal",
        "/private",
        "/root",
        "/sudo",
        "/keys",
        "/secrets",
        "/debug",
        "/graphql",
    )
    MAX_PAYLOAD_BYTES: int = 8 * 1024
    JWT_SEGMENT_RE: re.Pattern[str] = re.compile(
        r"^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]*)?$"
    )
    BEARER_RE: re.Pattern[str] = re.compile(r"^\s*Bearer\s+(\S+)\s*$", re.IGNORECASE)
    INJECTION_RE: re.Pattern[str] = re.compile(
        r"(?:\x00|\\x00|%00|['\";]|--|/\*|\*/)", re.IGNORECASE
    )
    ADMIN_SCOPE_RE: re.Pattern[str] = re.compile(r"(?:^|[:_\s,/])admin(?:$|[:_\s,/])", re.IGNORECASE)

    def __init__(
        self,
        block_threshold: float = 0.7,
        sensitive_paths: tuple[str, ...] | None = None,
    ) -> None:
        self.block_threshold: float = block_threshold
        self.sensitive_paths: tuple[str, ...] = (
            sensitive_paths if sensitive_paths is not None else self.DEFAULT_SENSITIVE_PATHS
        )

    @staticmethod
    def _decode_base64url(segment: str) -> bytes:
        if not segment:
            raise ValueError("Empty JWT segment")
        padded = segment + "=" * (-len(segment) % 4)
        try:
            return base64.urlsafe_b64decode(padded.encode("ascii"))
        except (ValueError, binascii.Error, UnicodeEncodeError) as exc:
            raise ValueError("Invalid base64url segment") from exc

    def _decode_jwt_unsafe(self, token: str) -> tuple[dict[str, Any], dict[str, Any]]:
        """Base64url-decode JWT header and payload without verifying signature."""
        parts = token.strip().split(".")
        if len(parts) not in (2, 3):
            raise ValueError("Invalid JWT segment count")

        header_bytes = self._decode_base64url(parts[0])
        payload_bytes = self._decode_base64url(parts[1])

        try:
            header = json.loads(header_bytes.decode("utf-8"))
            payload = json.loads(payload_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("Invalid JSON in JWT segment") from exc

        if not isinstance(header, dict) or not isinstance(payload, dict):
            raise ValueError("JWT header and payload must be JSON objects")

        return header, payload

    def _decoded_payload_size(self, token: str) -> int:
        parts = token.strip().split(".")
        if len(parts) < 2:
            return 0
        return len(self._decode_base64url(parts[1]))

    @staticmethod
    def _get_header_ci(headers: dict[str, Any], name: str) -> str | None:
        target = name.lower()
        for key, value in headers.items():
            if isinstance(key, str) and key.lower() == target and value is not None:
                return str(value)
        return None

    def _looks_like_jwt(self, candidate: str) -> bool:
        stripped = candidate.strip()
        if not self.JWT_SEGMENT_RE.match(stripped):
            return False
        try:
            self._decode_jwt_unsafe(stripped)
        except ValueError:
            return False
        return True

    def _extract_from_cookies(self, cookie_header: str) -> list[str]:
        tokens: list[str] = []
        parsed: SimpleCookie = SimpleCookie()
        try:
            parsed.load(cookie_header)
        except Exception:
            parsed = SimpleCookie()

        if parsed:
            for morsel in parsed.values():
                val = morsel.value.strip().strip('"')
                if self._looks_like_jwt(val):
                    tokens.append(val)
            return tokens

        for chunk in cookie_header.split(";"):
            if "=" not in chunk:
                continue
            _, raw_val = chunk.split("=", 1)
            val = raw_val.strip().strip('"')
            if self._looks_like_jwt(val):
                tokens.append(val)
        return tokens

    def _extract_from_query(self, ctx: dict[str, Any]) -> list[str]:
        tokens: list[str] = []
        raw_params: dict[str, Any] = {}

        for key in ("query_params", "query", "params"):
            val = ctx.get(key)
            if isinstance(val, dict):
                raw_params.update(val)
            elif isinstance(val, str) and val:
                for k, v_list in parse_qs(val.lstrip("?"), keep_blank_values=False).items():
                    if k not in raw_params and v_list:
                        raw_params[k] = v_list

        for url_key in ("url", "uri", "path", "raw_url"):
            url_val = ctx.get(url_key)
            if isinstance(url_val, str) and "?" in url_val:
                query_str = urlsplit(url_val).query
                for k, v_list in parse_qs(query_str, keep_blank_values=False).items():
                    if k not in raw_params and v_list:
                        raw_params[k] = v_list

        query_str_val = ctx.get("query_string")
        if isinstance(query_str_val, str) and query_str_val:
            for k, v_list in parse_qs(query_str_val.lstrip("?"), keep_blank_values=False).items():
                if k not in raw_params and v_list:
                    raw_params[k] = v_list

        for param_name in self.TOKEN_KEYS:
            value = raw_params.get(param_name)
            if isinstance(value, list):
                for item in value:
                    if isinstance(item, str) and self._looks_like_jwt(item):
                        tokens.append(item.strip())
            elif isinstance(value, str) and self._looks_like_jwt(value):
                tokens.append(value.strip())

        return tokens

    def _extract_from_json_body(self, ctx: dict[str, Any]) -> list[str]:
        tokens: list[str] = []
        body_obj: Any = None

        for key in ("json", "json_body", "body"):
            candidate = ctx.get(key)
            if candidate is None:
                continue
            if isinstance(candidate, dict):
                body_obj = candidate
                break
            if isinstance(candidate, (bytes, bytearray)):
                try:
                    candidate = candidate.decode("utf-8")
                except UnicodeDecodeError:
                    continue
            if isinstance(candidate, str) and candidate.strip():
                try:
                    parsed = json.loads(candidate)
                except json.JSONDecodeError:
                    continue
                if isinstance(parsed, dict):
                    body_obj = parsed
                    break

        if not isinstance(body_obj, dict):
            return tokens

        for field in self.TOKEN_KEYS:
            val = body_obj.get(field)
            if isinstance(val, str) and self._looks_like_jwt(val):
                tokens.append(val.strip())

        return tokens

    def _extract_tokens(self, ctx: dict[str, Any]) -> list[str]:
        candidates: list[str] = []
        headers = ctx.get("headers")
        if isinstance(headers, dict):
            auth_header = self._get_header_ci(headers, "Authorization")
            if auth_header:
                match = self.BEARER_RE.match(auth_header)
                if match:
                    bearer_token = match.group(1).strip()
                    if self._looks_like_jwt(bearer_token):
                        candidates.append(bearer_token)

            cookie_header = self._get_header_ci(headers, "Cookie")
            if cookie_header:
                candidates.extend(self._extract_from_cookies(cookie_header))

        cookies_dict = ctx.get("cookies")
        if isinstance(cookies_dict, dict):
            for val in cookies_dict.values():
                if isinstance(val, str) and self._looks_like_jwt(val):
                    candidates.append(val.strip())

        candidates.extend(self._extract_from_query(ctx))
        candidates.extend(self._extract_from_json_body(ctx))

        seen: set[str] = set()
        unique_tokens: list[str] = []
        for token in candidates:
            if token not in seen:
                seen.add(token)
                unique_tokens.append(token)
        return unique_tokens

    @classmethod
    def _iter_string_claims(cls, obj: Any, prefix: str = "") -> Iterator[tuple[str, str]]:
        if isinstance(obj, dict):
            for key, value in obj.items():
                key_str = str(key)
                path = f"{prefix}.{key_str}" if prefix else key_str
                yield from cls._iter_string_claims(value, path)
        elif isinstance(obj, list):
            for idx, item in enumerate(obj):
                path = f"{prefix}[{idx}]"
                yield from cls._iter_string_claims(item, path)
        elif isinstance(obj, str):
            yield prefix, obj

    def _has_algorithm_confusion(
        self,
        header: dict[str, Any],
        payload: dict[str, Any],
        ctx: dict[str, Any],
    ) -> bool:
        alg = header.get("alg")
        if not isinstance(alg, str) or alg.strip().upper() not in self.ASYMMETRIC_ALGS:
            return False

        jwk = header.get("jwk")
        if isinstance(jwk, dict):
            if str(jwk.get("kty", "")).strip().lower() == "oct" or "k" in jwk:
                return True

        kid = header.get("kid")
        if isinstance(kid, str):
            kid_lower = kid.lower()
            if any(hint in kid_lower for hint in self.SYMMETRIC_HINTS):
                return True

        for key, value in header.items():
            key_lower = str(key).lower()
            if key_lower in ("secret", "hmac", "symmetric", "shared_secret"):
                return True
            if key_lower not in ("alg", "kid", "jwk") and isinstance(value, str):
                val_lower = value.lower()
                if any(hint in val_lower for hint in ("hmac", "hs256", "hs384", "hs512", "symmetric", "oct")):
                    return True

        for key in ("kty", "secret", "hmac", "secret_hint", "alg_hint"):
            if key in payload:
                val = str(payload[key]).lower()
                if key != "kty" or val == "oct":
                    return True

        for ctx_key in ("jwt_secret", "hmac_secret", "secret_hint", "symmetric_secret", "key_type"):
            ctx_val = ctx.get(ctx_key)
            if ctx_val is not None:
                if ctx_key != "key_type" or str(ctx_val).lower() in ("oct", "hmac", "symmetric"):
                    return True

        return False

    def _has_privilege_escalation(self, payload: dict[str, Any]) -> list[str]:
        indicators: list[str] = []

        if payload.get("admin") is True:
            indicators.append("admin=true")

        role = payload.get("role")
        if isinstance(role, str) and role.strip().lower() == "admin":
            indicators.append('role="admin"')
        elif isinstance(role, list) and any(
            isinstance(item, str) and item.strip().lower() == "admin" for item in role
        ):
            indicators.append('role contains "admin"')

        roles = payload.get("roles")
        if isinstance(roles, list) and any(
            isinstance(item, str) and item.strip().lower() == "admin" for item in roles
        ):
            indicators.append('roles contains "admin"')

        if payload.get("is_superuser") is True:
            indicators.append("is_superuser=true")

        for scope_key in ("scope", "scopes"):
            scope_val = payload.get(scope_key)
            if isinstance(scope_val, str) and self.ADMIN_SCOPE_RE.search(scope_val):
                indicators.append(f'{scope_key} contains "admin"')
            elif isinstance(scope_val, list) and any(
                isinstance(item, str) and self.ADMIN_SCOPE_RE.search(item) for item in scope_val
            ):
                indicators.append(f'{scope_key} contains "admin"')

        return indicators

    def _is_sensitive_path(self, ctx: dict[str, Any]) -> bool:
        for key in ("path", "uri", "url", "endpoint"):
            raw = ctx.get(key)
            if not isinstance(raw, str) or not raw:
                continue
            normalized = urlsplit(raw).path.lower() or raw.lower()
            for prefix in self.sensitive_paths:
                pref_lower = prefix.lower()
                if normalized == pref_lower or normalized.startswith(f"{pref_lower}/"):
                    return True
        return False

    def _evaluate_token(self, token: str, ctx: dict[str, Any]) -> dict[str, Any]:
        header, payload = self._decode_jwt_unsafe(token)
        vulnerabilities: list[str] = []
        score = 0.0
        critical_block = False

        alg = header.get("alg")
        if isinstance(alg, str) and alg.strip().lower() == "none":
            vulnerabilities.append("Critical: JWT uses 'alg: none' without signature verification")
            score += 1.0
            critical_block = True

        if self._has_algorithm_confusion(header, payload, ctx):
            vulnerabilities.append(
                f"Algorithm confusion: asymmetric alg '{alg}' paired with symmetric key/secret hints"
            )
            score += 0.85

        priv_indicators = self._has_privilege_escalation(payload)
        if priv_indicators:
            vulnerabilities.append(
                f"Privilege escalation claim detected ({', '.join(priv_indicators)})"
            )
            score += 0.90

        payload_size = self._decoded_payload_size(token)
        if payload_size > self.MAX_PAYLOAD_BYTES:
            vulnerabilities.append(
                f"Token bomb: decoded payload size ({payload_size} bytes) exceeds 8 KB limit"
            )
            score += 0.75

        exp = payload.get("exp")
        now = time.time()
        if isinstance(exp, (int, float)) and not isinstance(exp, bool):
            if float(exp) < now and self._is_sensitive_path(ctx):
                vulnerabilities.append("Expired JWT token used on a sensitive path")
                score += 0.4

        if "iat" not in payload or payload.get("iat") is None or "exp" not in payload or payload.get("exp") is None:
            missing = [
                claim
                for claim in ("iat", "exp")
                if claim not in payload or payload.get(claim) is None
            ]
            vulnerabilities.append(f"Missing required timestamp claims: {', '.join(missing)}")
            score += 0.3

        injected_claims: list[str] = []
        for claim_path, claim_val in self._iter_string_claims(payload):
            if self.INJECTION_RE.search(claim_val):
                injected_claims.append(claim_path)
        if injected_claims:
            vulnerabilities.append(
                f"Injected characters (null byte or SQL metacharacters) in claims: {', '.join(injected_claims)}"
            )
            score += 0.80

        expected_issuer = os.environ.get("EXPECTED_ISSUER")
        if expected_issuer:
            actual_issuer = payload.get("iss")
            if actual_issuer != expected_issuer:
                vulnerabilities.append(
                    f"Issuer mismatch: expected '{expected_issuer}', got '{actual_issuer}'"
                )
                score += 0.5

        total_score = min(1.0, round(score, 4))
        blocked = critical_block or total_score >= self.block_threshold
        return {
            "score": total_score,
            "blocked": blocked,
            "vulnerabilities": vulnerabilities,
            "token_header": header,
        }

    async def analyze(self, ctx: dict[str, Any]) -> dict[str, Any]:
        """Analyze an HTTP request context for JWT security vulnerabilities."""
        tokens = self._extract_tokens(ctx)
        if not tokens:
            return {
                "score": 0.0,
                "blocked": False,
                "reason": "No JWT token found in request",
                "token_found": False,
                "vulnerabilities": [],
                "token_header": {},
            }

        best_score = 0.0
        any_blocked = False
        all_vulnerabilities: list[str] = []
        selected_header: dict[str, Any] = {}

        for token in tokens:
            try:
                evaluation = self._evaluate_token(token, ctx)
            except ValueError:
                continue

            if not selected_header or evaluation["score"] > best_score:
                selected_header = evaluation["token_header"]

            if evaluation["score"] > best_score:
                best_score = evaluation["score"]

            if evaluation["blocked"]:
                any_blocked = True

            for vuln in evaluation["vulnerabilities"]:
                if vuln not in all_vulnerabilities:
                    all_vulnerabilities.append(vuln)

        if not selected_header and not all_vulnerabilities:
            return {
                "score": 0.0,
                "blocked": False,
                "reason": "No valid JWT token found in request",
                "token_found": False,
                "vulnerabilities": [],
                "token_header": {},
            }

        reason = (
            "; ".join(all_vulnerabilities)
            if all_vulnerabilities
            else "JWT passed all security checks"
        )

        return {
            "score": best_score,
            "blocked": any_blocked,
            "reason": reason,
            "token_found": True,
            "vulnerabilities": all_vulnerabilities,
            "token_header": selected_header,
        }
