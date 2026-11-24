from __future__ import annotations

from collections import OrderedDict, deque
from dataclasses import dataclass, field
import hashlib
import re
import statistics
import threading
import time
from typing import Any, Mapping, Optional


# Good / verified crawlers and service bots (receive lower bot scores than scrapers/scanners)
KNOWN_GOOD_BOTS: dict[str, str] = {
    "googlebot": "Googlebot",
    "google-inspectiontool": "Google-InspectionTool",
    "googleother": "GoogleOther",
    "adsbot-google": "AdsBot-Google",
    "mediapartners-google": "Mediapartners-Google",
    "apis-google": "APIs-Google",
    "storebot-google": "Storebot-Google",
    "google-extended": "Google-Extended",
    "bingbot": "Bingbot",
    "msnbot": "MSNBot",
    "adidxbot": "adidxbot",
    "bingpreview": "BingPreview",
    "slurp": "Yahoo! Slurp",
    "duckduckbot": "DuckDuckBot",
    "duckduckgo-favicons-bot": "DuckDuckGo-Favicons-Bot",
    "baiduspider": "Baiduspider",
    "yandexbot": "YandexBot",
    "yandeximages": "YandexImages",
    "yandexaccessibilitybot": "YandexAccessibilityBot",
    "sogou": "Sogou Spider",
    "exabot": "Exabot",
    "applebot": "Applebot",
    "applebot-extended": "Applebot-Extended",
    "facebookexternalhit": "FacebookExternalHit",
    "meta-externalagent": "Meta-ExternalAgent",
    "facebot": "Facebot",
    "twitterbot": "Twitterbot",
    "linkedinbot": "LinkedInBot",
    "slackbot": "Slackbot",
    "slack-imgproxy": "Slack-ImgProxy",
    "discordbot": "Discordbot",
    "telegrambot": "TelegramBot",
    "whatsapp": "WhatsApp",
    "pinterestbot": "Pinterestbot",
    "redditbot": "Redditbot",
    "petalbot": "PetalBot",
    "uptimerobot": "UptimeRobot",
    "pingdom": "Pingdom",
    "statuscake": "StatusCake",
    "site24x7": "Site24x7",
    "newrelicpinger": "NewRelicPinger",
    "datadog": "Datadog Synthetics",
    "better uptime": "Better Uptime",
    "github-hookshot": "GitHub-Hookshot",
    "stripe/": "Stripe Webhook",
    "cloudflare-healthchecks": "Cloudflare Healthchecks",
    "amazonbot": "Amazonbot",
    "gptbot": "GPTBot",
    "oai-searchbot": "OAI-SearchBot",
    "chatgpt-user": "ChatGPT-User",
    "claudebot": "ClaudeBot",
    "claude-web": "Claude-Web",
    "anthropic-ai": "Anthropic-AI",
    "perplexitybot": "PerplexityBot",
    "ia_archiver": "Internet Archive",
    "archive.org_bot": "Archive.org Bot",
    "feedfetcher-google": "Feedfetcher-Google",
    "w3c_validator": "W3C Validator",
    "lighthouse": "Google Lighthouse",
    "chrome-lighthouse": "Chrome Lighthouse",
}

# Offensive security scanners, vulnerability probes, and brute-force tools
SCANNER_PATTERNS: dict[str, str] = {
    "masscan": "Masscan",
    "nmap": "Nmap",
    "nikto": "Nikto",
    "sqlmap": "sqlmap",
    "dirbuster": "DirBuster",
    "hydra": "THC-Hydra",
    "zgrab": "ZGrab",
    "gobuster": "Gobuster",
    "feroxbuster": "Feroxbuster",
    "dirb": "DIRB",
    "ffuf": "ffuf",
    "wfuzz": "wfuzz",
    "wpscan": "WPScan",
    "nuclei": "Nuclei",
    "nessus": "Nessus",
    "openvas": "OpenVAS",
    "acunetix": "Acunetix",
    "netsparker": "Netsparker",
    "invicti": "Invicti",
    "appscan": "IBM AppScan",
    "qualys": "QualysGuard",
    "burpsuite": "Burp Suite",
    "burp collaborator": "Burp Collaborator",
    "zaproxy": "OWASP ZAP",
    "owasp zap": "OWASP ZAP",
    "arachni": "Arachni",
    "skipfish": "Skipfish",
    "w3af": "w3af",
    "metasploit": "Metasploit",
    "commix": "Commix",
    "xsser": "XSSer",
    "dalfox": "Dalfox",
    "joomscan": "JoomScan",
    "droopescan": "Droopescan",
    "whatweb": "WhatWeb",
    "wafw00f": "wafw00f",
    "subfinder": "Subfinder",
    "amass": "Amass",
    "jaeles": "Jaeles",
    "havij": "Havij",
    "pangolin": "Pangolin",
    "vega/": "Vega Scanner",
    "paros": "Paros Proxy",
    "ratproxy": "Ratproxy",
    "grendel-scan": "Grendel-Scan",
    "webinspect": "WebInspect",
    "morfeus": "Morfeus Scanner",
    "zmeu": "ZmEu Scanner",
    "muieblackcat": "Muieblackcat",
    "grabber": "Grabber",
    "brutus": "Brutus",
    "medusa": "Medusa",
    "patator": "Patator",
    "shodan": "Shodan",
    "censys": "CensysInspect",
    "internetmeasurement": "InternetMeasurement",
    "palo alto networks": "Palo Alto Cortex Xpanse",
    "expanse": "Expanse Scanner",
    "leakix": "LeakIX",
    "driftnet": "Driftnet",
    "nuclei/": "Nuclei",
    "projectdiscovery": "ProjectDiscovery",
    "l9tcpid": "LeakIX l9tcpid",
    "fasthttp": "fasthttp",
}

# Known automated HTTP clients, scrapers, headless browsers, and generic bots
KNOWN_BOT_PATTERNS: dict[str, str] = {
    "curl": "curl",
    "python-requests": "python-requests",
    "go-http": "Go-http-client",
    "java/": "Java HTTP Client",
    "libwww": "libwww-perl",
    "scrapy": "Scrapy",
    "wget": "Wget",
    "python-urllib": "python-urllib",
    "urllib3": "urllib3",
    "aiohttp": "aiohttp",
    "httpx": "httpx",
    "httpie": "HTTPie",
    "pycurl": "PycURL",
    "mechanize": "Mechanize",
    "beautifulsoup": "BeautifulSoup",
    "colly": "Colly",
    "goutte": "Goutte",
    "guzzlehttp": "GuzzleHttp",
    "axios": "axios",
    "node-fetch": "node-fetch",
    "got/": "got",
    "undici": "Undici",
    "superagent": "SuperAgent",
    "okhttp": "OkHttp",
    "apache-httpclient": "Apache-HttpClient",
    "commons-httpclient": "Commons-HttpClient",
    "jersey/": "Jersey Client",
    "restsharp": "RestSharp",
    "ruby": "Ruby Net::HTTP",
    "faraday": "Faraday",
    "typhoeus": "Typhoeus",
    "lwp-trivial": "LWP::Simple",
    "lwp-request": "LWP::UserAgent",
    "http_request2": "PEAR HTTP_Request2",
    "winhttp": "WinHTTP",
    "cfnetwork": "CFNetwork",
    "postmanruntime": "PostmanRuntime",
    "insomnia": "Insomnia",
    "k6/": "k6 Load Tester",
    "locust": "Locust",
    "jmeter": "Apache JMeter",
    "siege/": "Siege",
    "wrk": "wrk",
    "hey/": "hey",
    "vegeta": "Vegeta",
    "apachebench": "ApacheBench",
    "phantomjs": "PhantomJS",
    "headlesschrome": "HeadlessChrome",
    "puppeteer": "Puppeteer",
    "playwright": "Playwright",
    "selenium": "Selenium",
    "webdriver": "WebDriver",
    "chromedp": "chromedp",
    "zombie.js": "Zombie.js",
    "htmlunit": "HtmlUnit",
    "casperjs": "CasperJS",
    "slimerjs": "SlimerJS",
    "splash": "Scrapinghub Splash",
    "ahrefsbot": "AhrefsBot",
    "semrushbot": "SemrushBot",
    "mj12bot": "MJ12bot",
    "dotbot": "DotBot",
    "blexbot": "BLEXBot",
    "megaindex": "MegaIndex",
    "serpstatbot": "SerpstatBot",
    "dataforseobot": "DataForSeoBot",
    "bytespider": "Bytespider",
    "ccbot": "CCBot",
    "omgilibot": "Omgilibot",
    "diffbot": "Diffbot",
    "proximic": "Proximic",
    "seznambot": "SeznamBot",
    "qwantify": "Qwantify",
    "rogerbot": "Rogerbot",
    "screaming frog": "Screaming Frog SEO Spider",
    "httrack": "HTTrack",
    "webcopier": "WebCopier",
    "teleport": "Teleport Pro",
    "offline explorer": "Offline Explorer",
    "emailcollector": "EmailCollector",
    "emailsiphon": "EmailSiphon",
    "webbandit": "WebBandit",
    "zeus": "Zeus",
    "fetch/": "Fetch",
    "nutch": "Apache Nutch",
    "heritrix": "Heritrix",
    "commoncrawl": "CommonCrawl",
    "turnitinbot": "TurnitinBot",
    "mediatoolkitbot": "Mediatoolkitbot",
    "barkrowler": "Barkrowler",
    "yandexmetrika": "YandexMetrika",
    "coccocbot": "CocCocBot",
    "zoominfobot": "ZoominfoBot",
    "censysinspect": "CensysInspect",
    "pdrlabs": "PDRLabs",
    "zgrab/": "ZGrab",
}

_GENERIC_BOT_REGEX = re.compile(
    r"\b([a-z0-9][a-z0-9_.-]*(?:bot|crawler|spider|scraper|scanner|fetcher|archiver))\b",
    re.IGNORECASE,
)

_BROWSER_VERSION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("Edge", re.compile(r"(?:Edg|Edge|EdgA|EdgiOS)/([\d.]+)", re.IGNORECASE)),
    ("Opera", re.compile(r"(?:OPR|Opera)/([\d.]+)", re.IGNORECASE)),
    ("Samsung Internet", re.compile(r"SamsungBrowser/([\d.]+)", re.IGNORECASE)),
    ("Brave", re.compile(r"Brave/([\d.]+)", re.IGNORECASE)),
    ("Vivaldi", re.compile(r"Vivaldi/([\d.]+)", re.IGNORECASE)),
    ("Yandex Browser", re.compile(r"YaBrowser/([\d.]+)", re.IGNORECASE)),
    ("Chrome", re.compile(r"(?:Chrome|CriOS)/([\d.]+)", re.IGNORECASE)),
    ("Firefox", re.compile(r"(?:Firefox|FxiOS)/([\d.]+)", re.IGNORECASE)),
    ("Safari", re.compile(r"Version/([\d.]+).*Safari/", re.IGNORECASE)),
    ("Internet Explorer", re.compile(r"(?:MSIE |rv:)([\d.]+)", re.IGNORECASE)),
]

_MOBILE_RE = re.compile(
    r"(?:Mobile|Android|iPhone|iPad|iPod|Windows Phone|BlackBerry|Opera Mini|IEMobile)",
    re.IGNORECASE,
)

_BOT_VERSION_RE_CACHE: dict[str, re.Pattern[str]] = {}


def _compile_pattern_table(table: Mapping[str, str]) -> list[tuple[str, str, re.Pattern[str]]]:
    """Compile pattern dictionary into boundary-aware regular expressions."""
    compiled: list[tuple[str, str, re.Pattern[str]]] = []
    for raw_pat, canonical in table.items():
        escaped = re.escape(raw_pat)
        # Use word-start boundary for alphanumeric starts to reduce false positives
        prefix = r"\b" if raw_pat[0].isalnum() else ""
        # Require trailing boundary only for short single-word tokens without punctuation
        suffix = r"(?=\b|/|\s|$|[^a-z0-9])" if raw_pat[-1].isalnum() and len(raw_pat) <= 5 else ""
        compiled.append((raw_pat, canonical, re.compile(f"{prefix}{escaped}{suffix}", re.IGNORECASE)))
    return compiled


_COMPILED_SCANNERS = _compile_pattern_table(SCANNER_PATTERNS)
_COMPILED_GOOD_BOTS = _compile_pattern_table(KNOWN_GOOD_BOTS)
_COMPILED_KNOWN_BOTS = _compile_pattern_table(KNOWN_BOT_PATTERNS)


@dataclass
class UserAgentInfo:
    """Parsed representation of a client User-Agent header."""

    browser: str
    version: str
    os: str
    is_bot: bool
    is_mobile: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "browser": self.browser,
            "version": self.version,
            "os": self.os,
            "is_bot": self.is_bot,
            "is_mobile": self.is_mobile,
        }


@dataclass
class ClientFingerprint:
    """Structured client fingerprint derived from an HTTP request context."""

    ip: str
    user_agent_parsed: UserAgentInfo
    tls_fingerprint_hint: Optional[str]
    accept_header_pattern: str
    language_header: Optional[str]
    timezone_offset_hint: Optional[str]
    screen_hint: Optional[str]
    canvas_hint: Optional[str]
    request_timing_variance: Optional[float]
    http2_indicator: bool
    raw_user_agent: str = ""
    http_version: str = "1.1"
    has_sec_ch_ua: bool = False
    has_sec_fetch_mode: bool = False
    has_body_without_content_type: bool = False
    bot_name: str = ""
    is_good_bot: bool = False
    is_scanner: bool = False
    fingerprint_hash: str = ""
    bot_indicators: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ip": self.ip,
            "user_agent_parsed": self.user_agent_parsed.to_dict(),
            "tls_fingerprint_hint": self.tls_fingerprint_hint,
            "accept_header_pattern": self.accept_header_pattern,
            "language_header": self.language_header,
            "timezone_offset_hint": self.timezone_offset_hint,
            "screen_hint": self.screen_hint,
            "canvas_hint": self.canvas_hint,
            "request_timing_variance": self.request_timing_variance,
            "http2_indicator": self.http2_indicator,
            "raw_user_agent": self.raw_user_agent,
            "http_version": self.http_version,
            "has_sec_ch_ua": self.has_sec_ch_ua,
            "has_sec_fetch_mode": self.has_sec_fetch_mode,
            "has_body_without_content_type": self.has_body_without_content_type,
            "bot_name": self.bot_name,
            "is_good_bot": self.is_good_bot,
            "is_scanner": self.is_scanner,
            "fingerprint_hash": self.fingerprint_hash,
            "bot_indicators": list(self.bot_indicators),
        }


class ClientFingerprinter:
    """Browser/client fingerprinting and bot-detection engine for AegisWAF."""

    def __init__(
        self,
        timing_window: int = 10,
        timing_variance_threshold_ms: float = 10.0,
        max_tracked_ips: int = 10000,
    ) -> None:
        if timing_window < 2:
            raise ValueError("timing_window must be at least 2")
        if timing_variance_threshold_ms < 0:
            raise ValueError("timing_variance_threshold_ms must be non-negative")
        if max_tracked_ips < 1:
            raise ValueError("max_tracked_ips must be at least 1")

        self.timing_window = timing_window
        self.timing_variance_threshold_ms = timing_variance_threshold_ms
        self.max_tracked_ips = max_tracked_ips
        self._lock = threading.Lock()
        self._request_timestamps: OrderedDict[str, deque[float]] = OrderedDict()

    def fingerprint(self, ctx: dict) -> ClientFingerprint:
        """Build a ClientFingerprint from an incoming request context dictionary."""
        headers = self._normalize_headers(ctx.get("headers"))

        ip = str(
            ctx.get("ip")
            or ctx.get("client_ip")
            or ctx.get("remote_addr")
            or headers.get("x-forwarded-for", "").split(",")[0].strip()
            or headers.get("x-real-ip", "")
            or "0.0.0.0"
        ).strip()

        raw_ua = str(ctx.get("user_agent") or headers.get("user-agent") or "").strip()
        is_bot, bot_name, category = self._classify_user_agent(raw_ua)
        ua_parsed = self._parse_user_agent(raw_ua, is_bot=is_bot, bot_name=bot_name)

        tls_hint = self._extract_tls_hint(ctx, headers)
        accept_pattern = self._extract_accept_pattern(headers)
        language_header = self._clean_optional(
            ctx.get("accept_language") or headers.get("accept-language")
        )
        timezone_hint = self._clean_optional(
            ctx.get("timezone_offset_hint")
            or ctx.get("timezone_offset")
            or headers.get("x-timezone-offset")
            or headers.get("x-client-timezone")
            or headers.get("timezone-offset")
        )
        screen_hint = self._clean_optional(
            ctx.get("screen_hint")
            or headers.get("x-screen-hint")
            or headers.get("x-screen-resolution")
            or headers.get("x-viewport")
            or headers.get("sec-ch-viewport-width")
        )
        canvas_hint = self._clean_optional(
            ctx.get("canvas_hint")
            or headers.get("x-canvas-hint")
            or headers.get("x-canvas-fingerprint")
            or headers.get("x-client-canvas")
            or headers.get("x-fp-canvas")
        )

        http_version = self._extract_http_version(ctx, headers)
        http2_indicator = self._is_http2_or_higher(ctx, headers, http_version)

        has_sec_ch_ua = "sec-ch-ua" in headers
        has_sec_fetch_mode = "sec-fetch-mode" in headers
        has_body_without_ct = self._has_body_without_content_type(ctx, headers)

        ts_raw = ctx.get("timestamp")
        now_ts = float(ts_raw) if ts_raw is not None else time.time()
        timing_variance = self._record_and_compute_timing_variance(ip, now_ts)

        indicators = self._collect_indicators(
            raw_ua=raw_ua,
            is_bot=is_bot,
            bot_name=bot_name,
            category=category,
            language_header=language_header,
            timing_variance=timing_variance,
            has_sec_ch_ua=has_sec_ch_ua,
            has_sec_fetch_mode=has_sec_fetch_mode,
            http_version=http_version,
            http2_indicator=http2_indicator,
            has_body_without_content_type=has_body_without_ct,
            accept_pattern=accept_pattern,
        )

        fp_hash = self._compute_fingerprint_hash(
            raw_ua=raw_ua,
            tls_hint=tls_hint,
            accept_pattern=accept_pattern,
            language_header=language_header,
            timezone_hint=timezone_hint,
            screen_hint=screen_hint,
            canvas_hint=canvas_hint,
            http2_indicator=http2_indicator,
        )

        return ClientFingerprint(
            ip=ip,
            user_agent_parsed=ua_parsed,
            tls_fingerprint_hint=tls_hint,
            accept_header_pattern=accept_pattern,
            language_header=language_header,
            timezone_offset_hint=timezone_hint,
            screen_hint=screen_hint,
            canvas_hint=canvas_hint,
            request_timing_variance=timing_variance,
            http2_indicator=http2_indicator,
            raw_user_agent=raw_ua,
            http_version=http_version,
            has_sec_ch_ua=has_sec_ch_ua,
            has_sec_fetch_mode=has_sec_fetch_mode,
            has_body_without_content_type=has_body_without_ct,
            bot_name=bot_name,
            is_good_bot=(category == "good_bot"),
            is_scanner=(category == "scanner"),
            fingerprint_hash=fp_hash,
            bot_indicators=indicators,
        )

    def bot_score(self, fp: ClientFingerprint) -> float:
        """Compute a normalized bot likelihood score in the range [0.0, 1.0]."""
        raw_ua = fp.raw_user_agent or ""
        is_scanner = fp.is_scanner
        is_good_bot = fp.is_good_bot
        is_bot = fp.user_agent_parsed.is_bot

        # Re-classify if the caller built ClientFingerprint manually with raw_user_agent
        if raw_ua and not (is_scanner or is_good_bot):
            classified_bot, _, category = self._classify_user_agent(raw_ua)
            if classified_bot:
                is_bot = True
                is_scanner = category == "scanner"
                is_good_bot = category == "good_bot"

        score = 0.0

        # 1. User-Agent bot / scanner / empty checks
        if is_scanner:
            score += 0.75
        elif is_good_bot:
            score += 0.20
        elif is_bot:
            score += 0.55
        elif not raw_ua:
            score += 0.35

        # 2. Missing Accept-Language header
        if not fp.language_header:
            score += 0.05 if is_good_bot else 0.15

        # 3. Perfectly regular request timing (variance < 10ms over last 10 requests)
        if (
            fp.request_timing_variance is not None
            and fp.request_timing_variance < self.timing_variance_threshold_ms
        ):
            score += 0.25

        # 4. Missing common browser headers (sec-ch-ua, sec-fetch-mode)
        if not fp.has_sec_ch_ua and not fp.has_sec_fetch_mode:
            score += 0.03 if is_good_bot else 0.15
        else:
            if not fp.has_sec_fetch_mode:
                score += 0.02 if is_good_bot else 0.10
            if not fp.has_sec_ch_ua:
                score += 0.01 if is_good_bot else 0.05

        # 5. HTTP/1.0 (legacy bots / simple scripts)
        if not fp.http2_indicator and self._is_http_1_0(fp.http_version):
            score += 0.20

        # 6. Non-empty request payload with no Content-Type header
        if fp.has_body_without_content_type:
            score += 0.20

        # 7. Missing or wildcard-only Accept header
        if not is_good_bot and fp.accept_header_pattern in ("missing", "*/*"):
            score += 0.05

        # Enforce floor for offensive scanners; keep clean known good bots lower-scored
        if is_scanner:
            score = max(score, 0.85)
        elif (
            is_good_bot
            and not fp.has_body_without_content_type
            and not self._is_http_1_0(fp.http_version)
            and (
                fp.request_timing_variance is None
                or fp.request_timing_variance >= self.timing_variance_threshold_ms
            )
        ):
            score = min(score, 0.35)

        return round(min(1.0, max(0.0, score)), 4)

    def is_known_bot(self, ua: str) -> tuple[bool, str]:
        """Determine whether a User-Agent string belongs to a known bot, scraper, or scanner."""
        is_bot, bot_name, _ = self._classify_user_agent(ua)
        return is_bot, bot_name

    def clear_timing_history(self, ip: Optional[str] = None) -> None:
        """Clear tracked request timestamps for one IP or all IPs."""
        with self._lock:
            if ip is None:
                self._request_timestamps.clear()
            else:
                self._request_timestamps.pop(ip, None)

    def _classify_user_agent(self, ua: str) -> tuple[bool, str, str]:
        if not ua or not ua.strip():
            return False, "", "none"

        for _, canonical, pattern in _COMPILED_SCANNERS:
            if pattern.search(ua):
                return True, canonical, "scanner"

        for _, canonical, pattern in _COMPILED_GOOD_BOTS:
            if pattern.search(ua):
                return True, canonical, "good_bot"

        for _, canonical, pattern in _COMPILED_KNOWN_BOTS:
            if pattern.search(ua):
                return True, canonical, "bot"

        generic_match = _GENERIC_BOT_REGEX.search(ua)
        if generic_match:
            token = generic_match.group(1)
            return True, token, "bot"

        return False, "", "browser"

    def _parse_user_agent(self, ua: str, is_bot: bool, bot_name: str) -> UserAgentInfo:
        if not ua:
            return UserAgentInfo(
                browser="Unknown",
                version="",
                os="Unknown",
                is_bot=is_bot,
                is_mobile=False,
            )

        os_name = self._detect_os(ua)
        is_mobile = bool(_MOBILE_RE.search(ua))

        if is_bot:
            version = self._extract_bot_version(ua, bot_name)
            return UserAgentInfo(
                browser=bot_name or "Bot",
                version=version,
                os=os_name,
                is_bot=True,
                is_mobile=is_mobile,
            )

        browser = "Unknown"
        version = ""
        for name, pattern in _BROWSER_VERSION_PATTERNS:
            match = pattern.search(ua)
            if match:
                browser = name
                version = match.group(1)
                break

        if browser == "Unknown" and "Safari/" in ua and "Chrome/" not in ua:
            browser = "Safari"

        return UserAgentInfo(
            browser=browser,
            version=version,
            os=os_name,
            is_bot=False,
            is_mobile=is_mobile,
        )

    @staticmethod
    def _detect_os(ua: str) -> str:
        low = ua.lower()
        if "windows nt 10.0" in low:
            return "Windows 10/11"
        if "windows nt 6.3" in low:
            return "Windows 8.1"
        if "windows nt 6.2" in low:
            return "Windows 8"
        if "windows nt 6.1" in low:
            return "Windows 7"
        if "windows phone" in low:
            return "Windows Phone"
        if "windows" in low:
            return "Windows"
        if "iphone" in low or "ipad" in low or "ipod" in low:
            return "iOS"
        if "android" in low:
            return "Android"
        if "mac os x" in low or "macintosh" in low:
            return "macOS"
        if "cros" in low:
            return "ChromeOS"
        if "ubuntu" in low or "debian" in low or "fedora" in low or "linux" in low or "x11" in low:
            return "Linux"
        if "freebsd" in low or "openbsd" in low or "netbsd" in low:
            return "BSD"
        return "Unknown"

    @staticmethod
    def _extract_bot_version(ua: str, bot_name: str) -> str:
        if not bot_name:
            return ""
        pat = _BOT_VERSION_RE_CACHE.get(bot_name)
        if pat is None:
            pat = re.compile(rf"{re.escape(bot_name)}[/\s-]?v?([\d]+(?:\.[\d]+)*)", re.IGNORECASE)
            _BOT_VERSION_RE_CACHE[bot_name] = pat
        match = pat.search(ua)
        if match:
            return match.group(1)
        fallback = re.search(r"/([\d]+(?:\.[\d]+)*)", ua)
        return fallback.group(1) if fallback else ""

    @staticmethod
    def _normalize_headers(raw_headers: Any) -> dict[str, str]:
        normalized: dict[str, str] = {}
        if not raw_headers:
            return normalized

        if isinstance(raw_headers, Mapping):
            items = raw_headers.items()
        elif isinstance(raw_headers, (list, tuple)):
            items = raw_headers
        else:
            return normalized

        for raw_k, raw_v in items:
            key = str(raw_k).strip().lower()
            if key.startswith("http_"):
                key = key[5:].replace("_", "-")
            elif "_" in key and "-" not in key:
                key = key.replace("_", "-")
            val = raw_v.decode("latin-1") if isinstance(raw_v, bytes) else str(raw_v)
            if key in normalized and normalized[key]:
                normalized[key] = f"{normalized[key]}, {val.strip()}"
            else:
                normalized[key] = val.strip()

        return normalized

    @staticmethod
    def _clean_optional(value: Any) -> Optional[str]:
        if value is None:
            return None
        text = str(value).strip()
        return text if text else None

    @staticmethod
    def _extract_tls_hint(ctx: Mapping[str, Any], headers: Mapping[str, str]) -> Optional[str]:
        direct = (
            ctx.get("tls_fingerprint_hint")
            or ctx.get("ja4")
            or ctx.get("ja3")
            or ctx.get("tls_fingerprint")
            or headers.get("x-ja4-fingerprint")
            or headers.get("x-ja4")
            or headers.get("x-ja3-fingerprint")
            or headers.get("x-ja3")
            or headers.get("x-tls-fingerprint")
        )
        if direct:
            return str(direct).strip()

        tls_info = ctx.get("tls")
        if isinstance(tls_info, Mapping):
            if tls_info.get("ja4"):
                return f"ja4:{tls_info['ja4']}"
            if tls_info.get("ja3"):
                return f"ja3:{tls_info['ja3']}"
            parts = [
                str(tls_info.get(k))
                for k in ("version", "cipher", "alpn")
                if tls_info.get(k)
            ]
            if parts:
                return ":".join(parts)

        ssl_proto = headers.get("x-ssl-protocol") or headers.get("x-tls-version")
        ssl_cipher = headers.get("x-ssl-cipher") or headers.get("x-tls-cipher")
        if ssl_proto or ssl_cipher:
            return ":".join(p for p in (ssl_proto, ssl_cipher) if p)

        return None

    @staticmethod
    def _extract_accept_pattern(headers: Mapping[str, str]) -> str:
        accept = headers.get("accept", "").strip()
        if not accept:
            return "missing"
        # Normalize whitespace around commas and semicolons for stable fingerprinting
        return re.sub(r"\s*([,;])\s*", r"\1", accept.lower())

    @staticmethod
    def _extract_http_version(ctx: Mapping[str, Any], headers: Mapping[str, str]) -> str:
        raw = (
            ctx.get("http_version")
            or ctx.get("protocol")
            or headers.get("x-http-version")
            or ""
        )
        text = str(raw).strip().upper()
        if not text:
            if ctx.get("http2"):
                return "2.0"
            return "1.1"
        if text.startswith("HTTP/"):
            return text[5:]
        if text in ("H2", "H2C", "2"):
            return "2.0"
        if text in ("H3", "3"):
            return "3.0"
        return text

    @staticmethod
    def _is_http2_or_higher(
        ctx: Mapping[str, Any], headers: Mapping[str, str], http_version: str
    ) -> bool:
        if ctx.get("http2") is True:
            return True
        if http_version.startswith(("2", "3")):
            return True
        tls_info = ctx.get("tls")
        if isinstance(tls_info, Mapping):
            alpn = str(tls_info.get("alpn") or "").lower()
            if alpn in ("h2", "h3"):
                return True
        if ":authority" in headers or ":method" in headers or ":path" in headers:
            return True
        return False

    @staticmethod
    def _is_http_1_0(http_version: str) -> bool:
        return http_version.strip().upper() in ("1.0", "HTTP/1.0")

    @staticmethod
    def _has_body_without_content_type(
        ctx: Mapping[str, Any], headers: Mapping[str, str]
    ) -> bool:
        content_type = (
            ctx.get("content_type")
            or headers.get("content-type")
            or ""
        ).strip()
        if content_type:
            return False

        for key in ("body", "payload", "raw_body", "data"):
            val = ctx.get(key)
            if val is not None:
                if isinstance(val, (bytes, bytearray, str)):
                    if len(val) > 0:
                        return True
                elif bool(val):
                    return True

        content_length = ctx.get("content_length") or headers.get("content-length")
        if content_length is not None:
            try:
                if int(content_length) > 0:
                    return True
            except (TypeError, ValueError):
                pass

        return False

    def _record_and_compute_timing_variance(self, ip: str, timestamp: float) -> Optional[float]:
        with self._lock:
            history = self._request_timestamps.get(ip)
            if history is None:
                history = deque(maxlen=self.timing_window)
                self._request_timestamps[ip] = history
            else:
                self._request_timestamps.move_to_end(ip)

            history.append(timestamp)

            while len(self._request_timestamps) > self.max_tracked_ips:
                self._request_timestamps.popitem(last=False)

            if len(history) < self.timing_window:
                return None

            timestamps = sorted(history)
            intervals_ms = [
                (timestamps[i] - timestamps[i - 1]) * 1000.0
                for i in range(1, len(timestamps))
            ]
            if len(intervals_ms) < 2:
                return 0.0
            return round(statistics.pstdev(intervals_ms), 4)

    def _collect_indicators(
        self,
        *,
        raw_ua: str,
        is_bot: bool,
        bot_name: str,
        category: str,
        language_header: Optional[str],
        timing_variance: Optional[float],
        has_sec_ch_ua: bool,
        has_sec_fetch_mode: bool,
        http_version: str,
        http2_indicator: bool,
        has_body_without_content_type: bool,
        accept_pattern: str,
    ) -> list[str]:
        indicators: list[str] = []
        if not raw_ua:
            indicators.append("missing_user_agent")
        elif is_bot:
            if category == "scanner":
                indicators.append(f"scanner_user_agent:{bot_name}")
            elif category == "good_bot":
                indicators.append(f"known_good_bot:{bot_name}")
            else:
                indicators.append(f"known_bot_user_agent:{bot_name}")

        if not language_header:
            indicators.append("missing_accept_language")
        if (
            timing_variance is not None
            and timing_variance < self.timing_variance_threshold_ms
        ):
            indicators.append("regular_request_timing")
        if not has_sec_ch_ua:
            indicators.append("missing_sec_ch_ua")
        if not has_sec_fetch_mode:
            indicators.append("missing_sec_fetch_mode")
        if not http2_indicator and self._is_http_1_0(http_version):
            indicators.append("http_1_0")
        if has_body_without_content_type:
            indicators.append("body_without_content_type")
        if accept_pattern in ("missing", "*/*"):
            indicators.append("generic_or_missing_accept")

        return indicators

    @staticmethod
    def _compute_fingerprint_hash(
        *,
        raw_ua: str,
        tls_hint: Optional[str],
        accept_pattern: str,
        language_header: Optional[str],
        timezone_hint: Optional[str],
        screen_hint: Optional[str],
        canvas_hint: Optional[str],
        http2_indicator: bool,
    ) -> str:
        components = "|".join(
            [
                raw_ua,
                tls_hint or "",
                accept_pattern,
                language_header or "",
                timezone_hint or "",
                screen_hint or "",
                canvas_hint or "",
                "h2" if http2_indicator else "h1",
            ]
        )
        return hashlib.sha256(components.encode("utf-8")).hexdigest()[:16]
