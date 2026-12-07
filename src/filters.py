"""Keyword, recency, and cross-feed deduplication filters for normalized feed items."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any


def _item_searchable_blob(item: dict[str, Any]) -> str:
    parts = [
        str(item.get("title") or ""),
        str(item.get("summary") or ""),
        str(item.get("contentText") or ""),
        " ".join(str(c) for c in (item.get("categories") or [])),
    ]
    return "\n".join(parts).lower()


def _parse_iso_utc(ts: str | None) -> datetime | None:
    if not ts:
        return None
    try:
        val = ts[:-1] + "+00:00" if ts.endswith("Z") else ts
        dt = datetime.fromisoformat(val)
        return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def filter_feed_items(
    items: list[dict[str, Any]],
    *,
    keywords: list[str] | None = None,
    exclude_keywords: list[str] | None = None,
    since_hours: int | None = None,
    max_items: int | None = None,
    now_utc: datetime | None = None,
) -> list[dict[str, Any]]:
    """Apply recency, keyword include/exclude filters, and per-feed item cap."""
    inc = [k.strip().lower() for k in (keywords or []) if isinstance(k, str) and k.strip()]
    exc = [k.strip().lower() for k in (exclude_keywords or []) if isinstance(k, str) and k.strip()]

    cutoff: datetime | None = None
    if since_hours is not None and since_hours > 0:
        ref_now = now_utc or datetime.now(timezone.utc)
        cutoff = ref_now - timedelta(hours=since_hours)

    kept: list[dict[str, Any]] = []
    for item in items:
        if cutoff is not None:
            pub_dt = _parse_iso_utc(item.get("publishedAt"))
            if pub_dt is None or pub_dt < cutoff:
                continue

        if inc or exc:
            blob = _item_searchable_blob(item)
            if inc and not any(kw in blob for kw in inc):
                continue
            if exc and any(kw in blob for kw in exc):
                continue

        kept.append(item)
        if max_items is not None and len(kept) >= max_items:
            break

    return kept


def deduplicate_items(
    items: list[dict[str, Any]],
    seen_hashes: set[str] | None = None,
) -> tuple[list[dict[str, Any]], int]:
    """Deduplicate items across feeds using contentHash, returning (unique_items, duplicates_removed)."""
    seen = seen_hashes if seen_hashes is not None else set()
    unique: list[dict[str, Any]] = []
    removed = 0

    for item in items:
        h = item.get("contentHash")
        if h and h in seen:
            removed += 1
            continue
        if h:
            seen.add(h)
        unique.append(item)

    return unique, removed
