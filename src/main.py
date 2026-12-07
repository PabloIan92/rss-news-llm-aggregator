"""Apify Actor entrypoint for RSS & News Multi-Feed Aggregator for AI/RAG."""

from __future__ import annotations

import asyncio
import socket
import time
from typing import Any

import httpx
from apify import Actor

from .filters import deduplicate_items, filter_feed_items
from .parser import (
    FeedParseError,
    FeedSecurityError,
    ParsedFeed,
    discover_feed_urls,
    is_probably_html,
    parse_feed,
)
from .ssrf import (
    DEFAULT_MAX_BYTES,
    FeedDownloadError,
    RobotsCache,
    RobotsDisallowedError,
    SSRFBlockedError,
    safe_fetch_bytes,
)


async def fetch_and_parse_feed(
    url: str,
    *,
    output_markdown: bool = True,
    respect_robots_txt: bool = True,
    max_bytes: int = DEFAULT_MAX_BYTES,
    robots_cache: RobotsCache | None = None,
    resolver=socket.getaddrinfo,
    transport: httpx.AsyncBaseTransport | None = None,
) -> tuple[ParsedFeed, bool]:
    """Fetch a feed URL (with HTML auto-discovery fallback) and parse safely.

    Returns (ParsedFeed, auto_discovered).
    """
    rcache = robots_cache or RobotsCache()

    if respect_robots_txt:
        await rcache.assert_allowed(url, resolver=resolver, transport=transport)

    res = await safe_fetch_bytes(
        url,
        max_bytes=max_bytes,
        resolver=resolver,
        transport=transport,
    )

    auto_discovered = False
    if is_probably_html(res.content, res.content_type):
        discovered = discover_feed_urls(res.content, res.final_url)
        if not discovered:
            raise FeedParseError(
                f"URL '{res.final_url}' returned HTML with no discoverable RSS/Atom/JSON feed <link> tags."
            )

        last_exc: Exception | None = None
        for candidate in discovered[:3]:
            try:
                if respect_robots_txt:
                    await rcache.assert_allowed(
                        candidate, resolver=resolver, transport=transport
                    )
                feed_res = await safe_fetch_bytes(
                    candidate,
                    max_bytes=max_bytes,
                    resolver=resolver,
                    transport=transport,
                )
                parsed = parse_feed(
                    feed_res.content,
                    feed_url=feed_res.final_url,
                    requested_url=url,
                    content_type=feed_res.content_type,
                    output_markdown=output_markdown,
                )
                auto_discovered = True
                return parsed, auto_discovered
            except SSRFBlockedError:
                raise
            except (FeedDownloadError, FeedParseError, FeedSecurityError) as exc:
                last_exc = exc
                continue

        raise FeedParseError(
            f"Auto-discovered feed candidate(s) from '{res.final_url}' failed: {last_exc}"
        )

    parsed = parse_feed(
        res.content,
        feed_url=res.final_url,
        requested_url=url,
        content_type=res.content_type,
        output_markdown=output_markdown,
    )
    return parsed, auto_discovered


async def _process_one_feed(
    url: str,
    *,
    max_items_per_feed: int,
    keywords: list[str],
    exclude_keywords: list[str],
    since_hours: int | None,
    output_markdown: bool,
    respect_robots_txt: bool,
    robots_cache: RobotsCache,
) -> dict[str, Any]:
    started = time.perf_counter()
    try:
        parsed, auto_discovered = await fetch_and_parse_feed(
            url,
            output_markdown=output_markdown,
            respect_robots_txt=respect_robots_txt,
            robots_cache=robots_cache,
        )

        raw_count = len(parsed.items)
        if raw_count < 1:
            duration_ms = int((time.perf_counter() - started) * 1000)
            Actor.log.warning(f"Feed '{url}' parsed with 0 items; skipping charge.")
            return {
                "requestedUrl": url,
                "feedUrl": parsed.feed_url,
                "feedTitle": parsed.feed_title,
                "feedFormat": parsed.feed_format,
                "autoDiscovered": auto_discovered,
                "status": "empty",
                "rawItemCount": 0,
                "filteredItemCount": 0,
                "items": [],
                "charged": False,
                "durationMs": duration_ms,
            }

        filtered = filter_feed_items(
            parsed.items,
            keywords=keywords,
            exclude_keywords=exclude_keywords,
            since_hours=since_hours,
            max_items=max_items_per_feed,
        )

        # Charge ONLY after confirmed successful parse with >= 1 item
        charge_res = await Actor.charge(event_name="feed-processed", count=1)
        charged = (
            bool(getattr(charge_res, "charged_count", 1) > 0)
            if charge_res is not None
            else True
        )
        duration_ms = int((time.perf_counter() - started) * 1000)

        return {
            "requestedUrl": url,
            "feedUrl": parsed.feed_url,
            "feedTitle": parsed.feed_title,
            "feedFormat": parsed.feed_format,
            "autoDiscovered": auto_discovered,
            "status": "ok",
            "rawItemCount": raw_count,
            "filteredItemCount": len(filtered),
            "items": filtered,
            "charged": charged,
            "durationMs": duration_ms,
        }

    except (
        SSRFBlockedError,
        RobotsDisallowedError,
        FeedDownloadError,
        FeedSecurityError,
        FeedParseError,
        ValueError,
    ) as exc:
        duration_ms = int((time.perf_counter() - started) * 1000)
        error_type = type(exc).__name__
        Actor.log.warning(f"Skipping feed '{url}' ({error_type}): {exc}")
        return {
            "requestedUrl": url,
            "status": "error",
            "errorType": error_type,
            "error": str(exc),
            "rawItemCount": 0,
            "filteredItemCount": 0,
            "items": [],
            "charged": False,
            "durationMs": duration_ms,
        }


async def main() -> None:
    async with Actor:
        started_all = time.perf_counter()
        actor_input = await Actor.get_input() or {}

        raw_urls = actor_input.get("feedUrls") or []
        if isinstance(raw_urls, str):
            raw_urls = [raw_urls]
        feed_urls = [u.strip() for u in raw_urls if isinstance(u, str) and u.strip()]

        if not feed_urls:
            await Actor.fail(
                status_message="Input 'feedUrls' must contain at least one public HTTP(S) feed or website URL."
            )
            return

        max_items = max(1, min(200, int(actor_input.get("maxItemsPerFeed", 25))))
        keywords = [
            k.strip()
            for k in (actor_input.get("keywords") or [])
            if isinstance(k, str) and k.strip()
        ]
        exclude_keywords = [
            k.strip()
            for k in (actor_input.get("excludeKeywords") or [])
            if isinstance(k, str) and k.strip()
        ]

        raw_since = actor_input.get("sinceHours")
        since_hours: int | None = None
        if raw_since is not None and str(raw_since).strip() != "":
            val = int(raw_since)
            if val > 0:
                since_hours = min(8760, val)

        deduplicate = bool(actor_input.get("deduplicate", True))
        output_markdown = bool(actor_input.get("outputMarkdown", True))
        respect_robots_txt = bool(actor_input.get("respectRobotsTxt", True))
        max_concurrency = max(1, min(15, int(actor_input.get("maxConcurrency", 5))))

        Actor.log.info(
            f"Starting RSS & News Multi-Feed Aggregator: feeds={len(feed_urls)}, "
            f"maxItemsPerFeed={max_items}, keywords={len(keywords)}, "
            f"excludeKeywords={len(exclude_keywords)}, sinceHours={since_hours}, "
            f"deduplicate={deduplicate}, outputMarkdown={output_markdown}, "
            f"respectRobotsTxt={respect_robots_txt}"
        )

        robots_cache = RobotsCache()
        sem = asyncio.Semaphore(max_concurrency)

        async def _guarded(u: str) -> dict[str, Any]:
            async with sem:
                return await _process_one_feed(
                    u,
                    max_items_per_feed=max_items,
                    keywords=keywords,
                    exclude_keywords=exclude_keywords,
                    since_hours=since_hours,
                    output_markdown=output_markdown,
                    respect_robots_txt=respect_robots_txt,
                    robots_cache=robots_cache,
                )

        feed_results = await asyncio.gather(*(_guarded(u) for u in feed_urls))

        seen_hashes: set[str] = set()
        total_items_pushed = 0
        total_duplicates_removed = 0

        for res in feed_results:
            items = res.pop("items", [])
            if not items:
                res["emittedItemCount"] = 0
                continue

            if deduplicate:
                unique_items, dups = deduplicate_items(items, seen_hashes)
                total_duplicates_removed += dups
            else:
                unique_items = items

            if unique_items:
                await Actor.push_data(unique_items)
                total_items_pushed += len(unique_items)
            res["emittedItemCount"] = len(unique_items)

        succeeded = [r for r in feed_results if r["status"] == "ok"]
        failed = [r for r in feed_results if r["status"] != "ok"]
        charged_events = sum(1 for r in succeeded if r.get("charged"))

        summary = {
            "totalFeedsRequested": len(feed_urls),
            "feedsSucceeded": len(succeeded),
            "feedsFailedOrEmpty": len(failed),
            "totalRawItems": sum(r.get("rawItemCount", 0) for r in feed_results),
            "totalItemsPushed": total_items_pushed,
            "duplicatesRemoved": total_duplicates_removed,
            "chargedEvents": charged_events,
            "durationMs": int((time.perf_counter() - started_all) * 1000),
            "feeds": feed_results,
        }
        await Actor.set_value("SUMMARY", summary)
        Actor.log.info(
            f"Completed: {summary['feedsSucceeded']}/{summary['totalFeedsRequested']} feeds ok, "
            f"{summary['totalItemsPushed']} articles pushed "
            f"({summary['duplicatesRemoved']} duplicates removed), "
            f"chargedEvents={summary['chargedEvents']} in {summary['durationMs']}ms"
        )
