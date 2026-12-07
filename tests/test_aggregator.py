"""Unit and security test suite for RSS & News Multi-Feed Aggregator."""

from __future__ import annotations

import socket
from datetime import datetime, timezone

import httpx
import pytest

from src.filters import deduplicate_items, filter_feed_items
from src.main import fetch_and_parse_feed
from src.parser import (
    FeedParseError,
    FeedSecurityError,
    canonicalize_url,
    compute_content_hash,
    discover_feed_urls,
    parse_datetime_utc,
    parse_feed,
)
from src.ssrf import (
    FeedDownloadError,
    RobotsCache,
    RobotsDisallowedError,
    SSRFBlockedError,
    is_ip_public,
    safe_fetch_bytes,
    validate_public_url,
)


def _fake_public_resolver(host, port, type=socket.SOCK_STREAM):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]


def _make_resolver(mapping: dict[str, str]):
    def _resolver(host, port, type=socket.SOCK_STREAM):
        ip = mapping.get(host, "93.184.216.34")
        family = socket.AF_INET6 if ":" in ip else socket.AF_INET
        return [(family, socket.SOCK_STREAM, 6, "", (ip, port))]

    return _resolver


SAMPLE_RSS_20 = b"""<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:content="http://purl.org/rss/1.0/modules/content/">
  <channel>
    <title>AI Engineering Weekly</title>
    <link>https://news.example.com/</link>
    <description>Curated AI engineering news</description>
    <item>
      <title><![CDATA[Building Deterministic RAG Pipelines with Python]]></title>
      <link>https://news.example.com/posts/rag-python?utm_source=rss&amp;utm_medium=feed</link>
      <dc:creator>Ada Lovelace</dc:creator>
      <pubDate>Sun, 06 Dec 2026 18:30:00 +0000</pubDate>
      <category>AI</category>
      <category>Python</category>
      <description><![CDATA[<p>Short summary about <strong>RAG</strong> pipelines.</p>]]></description>
      <content:encoded><![CDATA[
        <h2>Architecture Overview</h2>
        <p>Clean chunking and <a href="https://docs.example.com/rag">citation links</a> improve recall.</p>
        <ul><li>Step one</li><li>Step two</li></ul>
        <script>alert('xss')</script>
      ]]></content:encoded>
    </item>
    <item>
      <title>Sponsored: Buy Generic Widgets</title>
      <link>https://news.example.com/posts/widgets</link>
      <author>Promo Desk</author>
      <pubDate>Fri, 04 Dec 2026 10:00:00 +0000</pubDate>
      <category>Sponsored</category>
      <description>Promo content that should be easy to exclude.</description>
    </item>
  </channel>
</rss>
"""

SAMPLE_ATOM_10 = b"""<?xml version="1.0" encoding="utf-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <title>Cloud Security Feed</title>
  <link href="https://sec.example.org/atom.xml" rel="self"/>
  <entry>
    <title>Hardening XML Parsers Against XXE</title>
    <link href="https://sec.example.org/xxe-defense" rel="alternate"/>
    <id>urn:uuid:1234-5678</id>
    <published>2026-12-06T20:00:00Z</published>
    <updated>2026-12-06T21:00:00Z</updated>
    <author><name>Grace Hopper</name></author>
    <category term="security" label="Security"/>
    <summary>Why defusedxml stops DTD entity attacks cold.</summary>
    <content type="html">&lt;p&gt;Always disable &lt;code&gt;DOCTYPE&lt;/code&gt; and external entities.&lt;/p&gt;</content>
  </entry>
</feed>
"""

SAMPLE_JSON_FEED_11 = b"""{
  "version": "https://jsonfeed.org/version/1.1",
  "title": "Modern Dev Digest",
  "home_page_url": "https://dev.example.net/",
  "feed_url": "https://dev.example.net/feed.json",
  "items": [
    {
      "id": "post-1",
      "url": "https://news.example.com/posts/rag-python",
      "title": "Building Deterministic RAG Pipelines with Python (Cross-Posted)",
      "content_html": "<p>Cross-posted deep dive on <em>deterministic</em> RAG.</p>",
      "summary": "Cross-posted deep dive.",
      "date_published": "2026-12-06T19:00:00+00:00",
      "authors": [{"name": "Ada Lovelace"}, {"name": "Alan Turing"}],
      "tags": ["RAG", "LLM"]
    }
  ]
}"""

SAMPLE_HTML_AUTODISCOVERY = b"""<!DOCTYPE html>
<html>
<head>
  <title>Example Tech Blog</title>
  <link rel="stylesheet" href="/app.css">
  <link rel="alternate" type="application/atom+xml" title="Atom Feed" href="/feeds/atom.xml">
  <link rel="alternate" type="application/rss+xml" title="Main RSS" href="/feeds/rss.xml">
  <link rel="alternate" type="application/feed+json" title="JSON Feed" href="https://blog.example.com/feed.json">
</head>
<body><h1>Welcome</h1></body>
</html>
"""

XXE_ATTACK_PAYLOAD = b"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE foo [
  <!ELEMENT foo ANY >
  <!ENTITY xxe SYSTEM "file:///etc/passwd" >
]>
<rss version="2.0"><channel><title>&xxe;</title><item><title>&xxe;</title></item></channel></rss>
"""

BILLION_LAUGHS_PAYLOAD = b"""<?xml version="1.0"?>
<!DOCTYPE lolz [
  <!ENTITY lol "lol">
  <!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">
  <!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;">
]>
<rss version="2.0"><channel><title>&lol3;</title></channel></rss>
"""


# ---- 1. Format Parsing Tests (RSS 2.0, Atom 1.0, JSON Feed 1.1) ----


def test_parse_rss_20_full_normalization():
    parsed = parse_feed(
        SAMPLE_RSS_20,
        feed_url="https://news.example.com/rss.xml",
        requested_url="https://news.example.com/rss.xml",
        output_markdown=True,
    )
    assert parsed.feed_format == "rss"
    assert parsed.feed_title == "AI Engineering Weekly"
    assert len(parsed.items) == 2

    first = parsed.items[0]
    assert first["title"] == "Building Deterministic RAG Pipelines with Python"
    assert first["author"] == "Ada Lovelace"
    assert first["publishedAt"] == "2026-12-06T18:30:00Z"
    assert first["categories"] == ["AI", "Python"]
    assert "alert('xss')" not in first["contentText"]
    assert "alert('xss')" not in first["contentMarkdown"]
    assert "# Building Deterministic RAG Pipelines with Python" in first["contentMarkdown"]
    assert "[citation links](https://docs.example.com/rag)" in first["contentMarkdown"]
    assert "- Step one" in first["contentMarkdown"]
    assert first["wordCount"] > 5
    assert first["readingTimeMin"] >= 1
    assert len(first["contentHash"]) == 64


def test_parse_atom_10():
    parsed = parse_feed(
        SAMPLE_ATOM_10,
        feed_url="https://sec.example.org/atom.xml",
        output_markdown=True,
    )
    assert parsed.feed_format == "atom"
    assert parsed.feed_title == "Cloud Security Feed"
    assert len(parsed.items) == 1

    item = parsed.items[0]
    assert item["title"] == "Hardening XML Parsers Against XXE"
    assert item["url"] == "https://sec.example.org/xxe-defense"
    assert item["author"] == "Grace Hopper"
    assert item["publishedAt"] == "2026-12-06T20:00:00Z"
    assert item["categories"] == ["Security"]
    assert "`DOCTYPE`" in item["contentMarkdown"]


def test_parse_json_feed_11():
    parsed = parse_feed(
        SAMPLE_JSON_FEED_11,
        feed_url="https://dev.example.net/feed.json",
        content_type="application/feed+json",
        output_markdown=True,
    )
    assert parsed.feed_format == "json_feed"
    assert parsed.feed_title == "Modern Dev Digest"
    assert len(parsed.items) == 1

    item = parsed.items[0]
    assert item["author"] == "Ada Lovelace, Alan Turing"
    assert item["publishedAt"] == "2026-12-06T19:00:00Z"
    assert item["categories"] == ["RAG", "LLM"]
    assert "*deterministic*" in item["contentMarkdown"]


def test_output_markdown_disabled():
    parsed = parse_feed(
        SAMPLE_ATOM_10,
        feed_url="https://sec.example.org/atom.xml",
        output_markdown=False,
    )
    assert "contentMarkdown" not in parsed.items[0]


# ---- 2. HTML Auto-Discovery Tests ----


def test_discover_feed_urls_priority_and_resolution():
    urls = discover_feed_urls(SAMPLE_HTML_AUTODISCOVERY, "https://blog.example.com/index.html")
    assert urls == [
        "https://blog.example.com/feeds/rss.xml",
        "https://blog.example.com/feeds/atom.xml",
        "https://blog.example.com/feed.json",
    ]


@pytest.mark.asyncio
async def test_fetch_and_parse_auto_discovery_end_to_end():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/robots.txt":
            return httpx.Response(200, text="User-agent: *\nAllow: /\n")
        if request.url.path == "/":
            return httpx.Response(
                200,
                content=SAMPLE_HTML_AUTODISCOVERY,
                headers={"content-type": "text/html; charset=utf-8"},
            )
        if request.url.path == "/feeds/rss.xml":
            return httpx.Response(
                200,
                content=SAMPLE_RSS_20,
                headers={"content-type": "application/rss+xml"},
            )
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    parsed, auto_discovered = await fetch_and_parse_feed(
        "https://blog.example.com/",
        resolver=_fake_public_resolver,
        transport=transport,
    )
    assert auto_discovered is True
    assert parsed.feed_format == "rss"
    assert parsed.feed_url == "https://blog.example.com/feeds/rss.xml"
    assert parsed.requested_url == "https://blog.example.com/"
    assert len(parsed.items) == 2


@pytest.mark.asyncio
async def test_auto_discovery_blocks_ssrf_target():
    evil_html = b"""<!DOCTYPE html><html><head>
      <link rel="alternate" type="application/rss+xml" href="http://169.254.169.254/latest/meta-data/">
    </head><body></body></html>"""

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/robots.txt":
            return httpx.Response(404)
        return httpx.Response(200, content=evil_html, headers={"content-type": "text/html"})

    transport = httpx.MockTransport(handler)
    with pytest.raises(SSRFBlockedError):
        await fetch_and_parse_feed(
            "https://blog.example.com/",
            resolver=_fake_public_resolver,
            transport=transport,
        )


# ---- 3. Keyword, Recency, and Deduplication Tests ----


def test_keyword_include_exclude_and_recency_filtering():
    parsed = parse_feed(SAMPLE_RSS_20, feed_url="https://news.example.com/rss.xml")
    now = datetime(2026, 12, 7, 0, 0, 0, tzinfo=timezone.utc)

    # Recency filter (24h keeps only Dec 6 item, drops Dec 4 item)
    recent = filter_feed_items(parsed.items, since_hours=24, now_utc=now)
    assert len(recent) == 1
    assert "RAG" in recent[0]["title"]

    # Include keyword filter
    inc = filter_feed_items(parsed.items, keywords=["python"])
    assert len(inc) == 1
    assert inc[0]["author"] == "Ada Lovelace"

    # Exclude keyword filter
    exc = filter_feed_items(parsed.items, exclude_keywords=["sponsored"])
    assert len(exc) == 1
    assert "Widgets" not in exc[0]["title"]


def test_cross_feed_deduplication_ignores_utm_params():
    rss = parse_feed(SAMPLE_RSS_20, feed_url="https://news.example.com/rss.xml")
    jf = parse_feed(SAMPLE_JSON_FEED_11, feed_url="https://dev.example.net/feed.json")

    assert canonicalize_url(rss.items[0]["url"]) == canonicalize_url(jf.items[0]["url"])
    assert rss.items[0]["contentHash"] == jf.items[0]["contentHash"]

    seen: set[str] = set()
    u1, d1 = deduplicate_items(rss.items, seen)
    u2, d2 = deduplicate_items(jf.items, seen)

    assert len(u1) == 2 and d1 == 0
    assert len(u2) == 0 and d2 == 1


def test_content_hash_fallback_and_date_parser():
    h1 = compute_content_hash("", "Breaking News  Title", "https://a.example.com/rss")
    h2 = compute_content_hash("", "  breaking news title ", "https://a.example.com/rss/")
    assert h1 == h2
    assert parse_datetime_utc("Sun, 06 Dec 2026 18:30:00 -0300") == "2026-12-06T21:30:00Z"
    assert parse_datetime_utc("2026-12-06T12:00:00+02:00") == "2026-12-06T10:00:00Z"


# ---- 4. Security Tests: XXE, Billion Laughs, SSRF, Size Cap, Robots.txt ----


def test_xxe_attack_strictly_rejected():
    with pytest.raises(FeedSecurityError):
        parse_feed(XXE_ATTACK_PAYLOAD, feed_url="https://attacker.example.com/xxe.xml")


def test_billion_laughs_entity_expansion_strictly_rejected():
    with pytest.raises(FeedSecurityError):
        parse_feed(BILLION_LAUGHS_PAYLOAD, feed_url="https://attacker.example.com/lol.xml")


@pytest.mark.parametrize(
    "bad_ip",
    [
        "127.0.0.1",
        "10.0.0.1",
        "172.16.0.5",
        "192.168.1.10",
        "100.64.0.1",       # CGNAT / Tailscale
        "100.127.255.254",  # CGNAT upper bound
        "169.254.169.254",  # AWS/GCP/Azure metadata
        "0.0.0.0",
        "::1",
        "fc00::1",          # IPv6 ULA
        "fd12:3456::1",     # IPv6 ULA
        "fe80::1",          # IPv6 link-local
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
    ],
)
def test_ssrf_blocks_non_public_ips(bad_ip):
    assert is_ip_public(bad_ip) is False
    host_part = f"[{bad_ip}]" if ":" in bad_ip else bad_ip
    with pytest.raises(SSRFBlockedError):
        validate_public_url(f"http://{host_part}/feed.xml", resolver=_fake_public_resolver)


@pytest.mark.parametrize(
    "bad_url",
    [
        "file:///etc/passwd",
        "ftp://example.com/feed.xml",
        "gopher://127.0.0.1:6379/_INFO",
        "http://user:secret@example.com/feed.xml",
        "http://localhost/rss",
        "http://metadata.google.internal/computeMetadata/v1/",
        "https://service.internal/feed",
        "https://printer.local/feed",
        "",
    ],
)
def test_ssrf_blocks_dangerous_urls(bad_url):
    with pytest.raises(SSRFBlockedError):
        validate_public_url(bad_url, resolver=_fake_public_resolver)


@pytest.mark.asyncio
async def test_ssrf_blocks_redirect_to_metadata_ip():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            302,
            headers={"location": "http://169.254.169.254/latest/meta-data/iam/security-credentials/"},
        )

    transport = httpx.MockTransport(handler)
    with pytest.raises(SSRFBlockedError):
        await safe_fetch_bytes(
            "https://public.example.com/redirect",
            resolver=_fake_public_resolver,
            transport=transport,
        )


@pytest.mark.asyncio
async def test_ssrf_blocks_dns_resolving_to_private_ip():
    resolver = _make_resolver({"rebind.example.com": "10.0.0.42"})
    with pytest.raises(SSRFBlockedError):
        await safe_fetch_bytes("https://rebind.example.com/feed.xml", resolver=resolver)


@pytest.mark.asyncio
async def test_streaming_byte_cap_enforced():
    big_body = b"A" * 2048

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=big_body)

    transport = httpx.MockTransport(handler)
    with pytest.raises(FeedDownloadError, match="exceeded max allowed size|exceeds max allowed size"):
        await safe_fetch_bytes(
            "https://public.example.com/huge.xml",
            max_bytes=1024,
            resolver=_fake_public_resolver,
            transport=transport,
        )


@pytest.mark.asyncio
async def test_robots_txt_disallow_respected():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/robots.txt":
            return httpx.Response(200, text="User-agent: *\nDisallow: /private-feed/\n")
        return httpx.Response(200, content=SAMPLE_RSS_20)

    transport = httpx.MockTransport(handler)
    cache = RobotsCache()
    with pytest.raises(RobotsDisallowedError):
        await fetch_and_parse_feed(
            "https://news.example.com/private-feed/rss.xml",
            respect_robots_txt=True,
            robots_cache=cache,
            resolver=_fake_public_resolver,
            transport=transport,
        )

    # Same URL succeeds when respect_robots_txt=False
    parsed, _ = await fetch_and_parse_feed(
        "https://news.example.com/private-feed/rss.xml",
        respect_robots_txt=False,
        robots_cache=cache,
        resolver=_fake_public_resolver,
        transport=transport,
    )
    assert len(parsed.items) == 2


def test_malformed_feed_raises_parse_error():
    with pytest.raises(FeedParseError):
        parse_feed(b"<notafeed><hello/></notafeed>", feed_url="https://example.com/bad")


@pytest.mark.asyncio
async def test_pay_per_event_charges_only_valid_non_empty_feeds(monkeypatch):
    from src import main as actor_main

    charged_calls: list[tuple[str, int]] = []

    class DummyChargeRes:
        charged_count = 1

    async def fake_charge(event_name: str, count: int = 1):
        charged_calls.append((event_name, count))
        return DummyChargeRes()

    monkeypatch.setattr(actor_main.Actor, "charge", fake_charge)

    async def fake_fetch_ok(url, **kwargs):
        return parse_feed(SAMPLE_RSS_20, feed_url=url), False

    monkeypatch.setattr(actor_main, "fetch_and_parse_feed", fake_fetch_ok)
    res_ok = await actor_main._process_one_feed(
        "https://news.example.com/rss.xml",
        max_items_per_feed=10,
        keywords=[],
        exclude_keywords=[],
        since_hours=None,
        output_markdown=True,
        respect_robots_txt=True,
        robots_cache=RobotsCache(),
    )
    assert res_ok["status"] == "ok"
    assert res_ok["charged"] is True
    assert charged_calls == [("feed-processed", 1)]

    # Empty feed -> 0 charge
    async def fake_fetch_empty(url, **kwargs):
        return parse_feed(b"<rss version='2.0'><channel><title>Empty</title></channel></rss>", feed_url=url), False

    monkeypatch.setattr(actor_main, "fetch_and_parse_feed", fake_fetch_empty)
    res_empty = await actor_main._process_one_feed(
        "https://news.example.com/empty.xml",
        max_items_per_feed=10,
        keywords=[],
        exclude_keywords=[],
        since_hours=None,
        output_markdown=True,
        respect_robots_txt=True,
        robots_cache=RobotsCache(),
    )
    assert res_empty["status"] == "empty"
    assert res_empty["charged"] is False
    assert len(charged_calls) == 1

    # SSRF error -> 0 charge
    async def fake_fetch_ssrf(url, **kwargs):
        raise SSRFBlockedError("Blocked private IP")

    monkeypatch.setattr(actor_main, "fetch_and_parse_feed", fake_fetch_ssrf)
    res_err = await actor_main._process_one_feed(
        "http://169.254.169.254/latest/meta-data/",
        max_items_per_feed=10,
        keywords=[],
        exclude_keywords=[],
        since_hours=None,
        output_markdown=True,
        respect_robots_txt=True,
        robots_cache=RobotsCache(),
    )
    assert res_err["status"] == "error"
    assert res_err["charged"] is False
    assert len(charged_calls) == 1

