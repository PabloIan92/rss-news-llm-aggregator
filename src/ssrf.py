"""Strict per-hop DNS SSRF guard, streaming byte cap, and robots.txt checker."""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from dataclasses import dataclass
from urllib.parse import urljoin, urlparse
from urllib.robotparser import RobotFileParser

import httpx

ALLOWED_SCHEMES = {"http", "https"}
DEFAULT_MAX_BYTES = 5 * 1024 * 1024  # 5 MB per feed
ROBOTS_MAX_BYTES = 512 * 1024  # 512 KB per robots.txt
DEFAULT_TIMEOUT = 20.0
ROBOTS_TIMEOUT = 8.0
DEFAULT_MAX_REDIRECTS = 5
USER_AGENT = (
    "RSSNewsLLMAggregator/1.0 (+https://apify.com/pabloian92/rss-news-llm-aggregator)"
)
FEED_ACCEPT_HEADER = (
    "application/rss+xml, application/atom+xml, application/feed+json, "
    "application/xml;q=0.9, text/xml;q=0.9, application/json;q=0.8, "
    "text/html;q=0.7, */*;q=0.5"
)

# Explicit CGNAT, cloud metadata, benchmark, doc, and IPv6 ULA/link-local ranges
BLOCKED_NETWORKS = (
    ipaddress.ip_network("100.64.0.0/10"),    # Shared Address Space (RFC 6598 / CGNAT)
    ipaddress.ip_network("169.254.0.0/16"),   # IPv4 Link-Local / Cloud Metadata
    ipaddress.ip_network("192.0.0.0/24"),     # IETF Protocol Assignments
    ipaddress.ip_network("192.0.2.0/24"),     # TEST-NET-1
    ipaddress.ip_network("198.18.0.0/15"),    # Benchmarking
    ipaddress.ip_network("198.51.100.0/24"),  # TEST-NET-2
    ipaddress.ip_network("203.0.113.0/24"),   # TEST-NET-3
    ipaddress.ip_network("fc00::/7"),         # IPv6 Unique Local (ULA)
    ipaddress.ip_network("fe80::/10"),        # IPv6 Link-Local
)


class SSRFBlockedError(ValueError):
    """Raised when a URL or resolved IP violates SSRF safety rules."""


class FeedDownloadError(RuntimeError):
    """Raised when downloading a remote feed or page fails."""


class RobotsDisallowedError(FeedDownloadError):
    """Raised when target host's robots.txt disallows fetching the URL."""


@dataclass
class FetchedResource:
    requested_url: str
    final_url: str
    status_code: int
    content_type: str
    content: bytes


def is_ip_public(ip_str: str) -> bool:
    """Return True only if IP is a globally routable public unicast address."""
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False

    # Unwrap IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1, ::ffff:169.254.169.254)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped

    if (
        not ip.is_global
        or ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return False

    for net in BLOCKED_NETWORKS:
        if ip.version == net.version and ip in net:
            return False

    return True


def validate_public_url(url: str, resolver=socket.getaddrinfo) -> tuple[str, list[str]]:
    """Validate URL syntax and ensure every DNS-resolved IP is globally public."""
    if not isinstance(url, str) or not url.strip():
        raise SSRFBlockedError("URL must be a non-empty string.")

    cleaned = url.strip()
    try:
        parsed = urlparse(cleaned)
        host = parsed.hostname
        port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    except ValueError as exc:
        raise SSRFBlockedError(f"Invalid URL syntax: {exc}") from exc

    if parsed.scheme.lower() not in ALLOWED_SCHEMES:
        raise SSRFBlockedError(
            f"Unsupported URL scheme '{parsed.scheme}'. Only http and https are allowed."
        )

    if parsed.username or parsed.password:
        raise SSRFBlockedError("URLs with embedded credentials are not allowed.")

    if not host:
        raise SSRFBlockedError("URL is missing a valid hostname.")

    lower_host = host.lower().rstrip(".")
    if lower_host in {
        "localhost",
        "localhost.localdomain",
        "metadata.google.internal",
        "metadata",
    } or lower_host.endswith((".localhost", ".local", ".internal")):
        raise SSRFBlockedError(f"Blocked internal hostname: '{host}'.")

    # Direct IP literal check (do NOT catch SSRFBlockedError inside except ValueError)
    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        ip_obj = None

    if ip_obj is not None:
        if not is_ip_public(host):
            raise SSRFBlockedError(f"Blocked non-public IP address: '{host}'.")
        return cleaned, [host]

    try:
        infos = resolver(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise FeedDownloadError(f"DNS resolution failed for '{host}': {exc}") from exc

    resolved_ips = sorted({info[4][0] for info in infos if info and len(info) >= 5})
    if not resolved_ips:
        raise FeedDownloadError(f"No DNS records resolved for '{host}'.")

    for ip_str in resolved_ips:
        if not is_ip_public(ip_str):
            raise SSRFBlockedError(
                f"Host '{host}' resolved to non-public IP '{ip_str}'."
            )

    return cleaned, resolved_ips


async def safe_fetch_bytes(
    url: str,
    *,
    max_bytes: int = DEFAULT_MAX_BYTES,
    timeout: float = DEFAULT_TIMEOUT,
    max_redirects: int = DEFAULT_MAX_REDIRECTS,
    accept: str = FEED_ACCEPT_HEADER,
    resolver=socket.getaddrinfo,
    transport: httpx.AsyncBaseTransport | None = None,
) -> FetchedResource:
    """Download a public HTTP(S) resource with per-hop SSRF checks and streaming byte cap."""
    current_url, _ = validate_public_url(url, resolver=resolver)

    client_kwargs: dict = {
        "follow_redirects": False,
        "timeout": httpx.Timeout(timeout),
        "headers": {
            "User-Agent": USER_AGENT,
            "Accept": accept,
        },
    }
    if transport is not None:
        client_kwargs["transport"] = transport

    async with httpx.AsyncClient(**client_kwargs) as client:
        for _ in range(max_redirects + 1):
            validate_public_url(current_url, resolver=resolver)
            try:
                async with client.stream("GET", current_url) as resp:
                    if resp.status_code in {301, 302, 303, 307, 308}:
                        location = resp.headers.get("location")
                        if not location:
                            raise FeedDownloadError(
                                f"HTTP {resp.status_code} redirect without Location header."
                            )
                        current_url = urljoin(current_url, location)
                        continue

                    if resp.status_code != 200:
                        raise FeedDownloadError(
                            f"HTTP {resp.status_code} when fetching '{current_url}'."
                        )

                    content_length = resp.headers.get("content-length")
                    if content_length:
                        try:
                            if int(content_length) > max_bytes:
                                raise FeedDownloadError(
                                    f"Resource exceeds max allowed size ({int(content_length)} > {max_bytes} bytes)."
                                )
                        except ValueError:
                            pass

                    chunks: list[bytes] = []
                    total = 0
                    async for chunk in resp.aiter_bytes(chunk_size=65536):
                        total += len(chunk)
                        if total > max_bytes:
                            raise FeedDownloadError(
                                f"Response stream exceeded max allowed size ({max_bytes} bytes)."
                            )
                        chunks.append(chunk)

                    content = b"".join(chunks)
                    if not content:
                        raise FeedDownloadError("Downloaded response body is empty.")

                    return FetchedResource(
                        requested_url=url,
                        final_url=current_url,
                        status_code=resp.status_code,
                        content_type=resp.headers.get("content-type", ""),
                        content=content,
                    )
            except (SSRFBlockedError, FeedDownloadError):
                raise
            except httpx.HTTPError as exc:
                raise FeedDownloadError(
                    f"HTTP error while fetching '{current_url}': {exc}"
                ) from exc

    raise FeedDownloadError(
        f"Exceeded maximum redirects ({max_redirects}) while fetching '{url}'."
    )


class RobotsCache:
    """Per-origin robots.txt cache backed by the same SSRF-hardened fetcher."""

    def __init__(self) -> None:
        self._cache: dict[str, RobotFileParser | None] = {}
        self._locks: dict[str, asyncio.Lock] = {}

    async def assert_allowed(
        self,
        url: str,
        *,
        resolver=socket.getaddrinfo,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        """Raise RobotsDisallowedError if robots.txt blocks url, or SSRFBlockedError if unsafe."""
        cleaned, _ = validate_public_url(url, resolver=resolver)
        parsed = urlparse(cleaned)
        origin = f"{parsed.scheme.lower()}://{parsed.netloc}"

        lock = self._locks.setdefault(origin, asyncio.Lock())
        async with lock:
            if origin not in self._cache:
                robots_url = f"{origin}/robots.txt"
                try:
                    res = await safe_fetch_bytes(
                        robots_url,
                        max_bytes=ROBOTS_MAX_BYTES,
                        timeout=ROBOTS_TIMEOUT,
                        max_redirects=3,
                        accept="text/plain, */*;q=0.5",
                        resolver=resolver,
                        transport=transport,
                    )
                    rp = RobotFileParser()
                    rp.set_url(robots_url)
                    rp.parse(res.content.decode("utf-8", errors="replace").splitlines())
                    self._cache[origin] = rp
                except SSRFBlockedError:
                    raise
                except FeedDownloadError:
                    # RFC 9309: unreachable / 404 robots.txt permits crawling
                    self._cache[origin] = None

        rp = self._cache.get(origin)
        if rp is not None and not rp.can_fetch(USER_AGENT, cleaned):
            raise RobotsDisallowedError(
                f"Fetching '{cleaned}' is disallowed by '{origin}/robots.txt'."
            )
