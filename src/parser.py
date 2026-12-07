"""XXE-safe RSS 2.0, Atom 1.0, and JSON Feed 1.1 parser with HTML auto-discovery and RAG Markdown."""

from __future__ import annotations

import hashlib
import json
import math
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse

from bs4 import BeautifulSoup, NavigableString, Tag
from defusedxml import DefusedXmlException
from defusedxml import ElementTree as DefusedET

TRACKING_QUERY_PREFIXES = ("utm_",)
TRACKING_QUERY_KEYS = {"fbclid", "gclid", "mc_cid", "mc_eid", "ref", "ref_src", "igshid"}

FEED_MIME_PRIORITY = {
    "application/rss+xml": 1,
    "application/atom+xml": 2,
    "application/feed+json": 3,
    "text/rss+xml": 4,
    "text/atom+xml": 5,
    "application/xml": 6,
    "text/xml": 7,
}


class FeedParseError(RuntimeError):
    """Raised when feed content cannot be parsed as RSS, Atom, or JSON Feed."""


class FeedSecurityError(FeedParseError):
    """Raised when XML content contains forbidden DTD, XXE, or entity expansion payloads."""


@dataclass
class ParsedFeed:
    feed_title: str
    feed_url: str
    requested_url: str
    feed_format: str
    items: list[dict[str, Any]] = field(default_factory=list)


def _local_name(tag: str) -> str:
    """Strip XML namespace URI from an ElementTree tag."""
    if "}" in tag:
        return tag.rsplit("}", 1)[1].lower()
    return tag.lower()


def _text_of(elem: Any) -> str:
    if elem is None:
        return ""
    return (elem.text or "").strip()


def _collapse_ws(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def canonicalize_url(url: str) -> str:
    """Normalize article URL for deterministic cross-feed deduplication."""
    if not url or not isinstance(url, str):
        return ""
    raw = url.strip()
    parsed = urlparse(raw)
    if not parsed.scheme or not parsed.netloc:
        return raw

    filtered_params = [
        (k, v)
        for k, v in parse_qsl(parsed.query, keep_blank_values=True)
        if k.lower() not in TRACKING_QUERY_KEYS
        and not any(k.lower().startswith(p) for p in TRACKING_QUERY_PREFIXES)
    ]
    filtered_params.sort()
    path = parsed.path or "/"
    if path != "/" and path.endswith("/"):
        path = path.rstrip("/")

    return urlunparse(
        (
            parsed.scheme.lower(),
            parsed.netloc.lower(),
            path,
            "",
            urlencode(filtered_params),
            "",
        )
    )


def compute_content_hash(url: str, title: str, feed_url: str = "") -> str:
    """Compute a deterministic SHA-256 hash from canonical URL or fallback title."""
    canon_url = canonicalize_url(url)
    if canon_url:
        key = f"url::{canon_url}"
    else:
        norm_title = _collapse_ws(title).lower()
        norm_feed = canonicalize_url(feed_url)
        key = f"title::{norm_feed}::{norm_title}"
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def parse_datetime_utc(raw: str | None) -> str | None:
    """Parse RFC 2822 or ISO-8601 date strings and return ISO-8601 UTC ('...Z')."""
    if not raw or not isinstance(raw, str):
        return None
    val = raw.strip()
    if not val:
        return None

    # 1) Try ISO-8601 (handles 'Z', offsets, fractional seconds, YYYY-MM-DD)
    iso_candidate = val[:-1] + "+00:00" if val.endswith(("Z", "z")) else val
    try:
        dt = datetime.fromisoformat(iso_candidate)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        dt_utc = dt.astimezone(timezone.utc)
        return dt_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        pass

    # 2) Try RFC 2822 / HTTP-date (standard RSS pubDate)
    try:
        dt = parsedate_to_datetime(val)
        if dt is not None:
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            dt_utc = dt.astimezone(timezone.utc)
            return dt_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
    except (TypeError, ValueError):
        pass

    return None


def _strip_noise_tags(soup: BeautifulSoup) -> None:
    for tag in soup.find_all(["script", "style", "noscript", "iframe", "svg", "template"]):
        tag.decompose()


def html_to_clean_text(raw_html: str) -> str:
    """Convert HTML (or plain text) into clean normalized plain text."""
    if not raw_html:
        return ""
    if "<" not in raw_html and "&" not in raw_html:
        return re.sub(r"[ \t]+", " ", raw_html).strip()

    soup = BeautifulSoup(raw_html, "html.parser")
    _strip_noise_tags(soup)

    for br in soup.find_all("br"):
        br.replace_with("\n")

    block_tags = {"p", "div", "li", "h1", "h2", "h3", "h4", "h5", "h6", "blockquote", "pre", "tr"}
    for tag in soup.find_all(block_tags):
        tag.insert_before("\n")
        tag.insert_after("\n")

    text = soup.get_text(" ", strip=False)
    lines = [re.sub(r"[ \t]+", " ", ln).strip() for ln in text.splitlines()]
    cleaned = "\n\n".join(ln for ln in lines if ln)
    return re.sub(r"\n{3,}", "\n\n", cleaned).strip()


def _render_inline_md(node: Any) -> str:
    if isinstance(node, NavigableString):
        return re.sub(r"\s+", " ", str(node))

    if not isinstance(node, Tag):
        return ""

    name = node.name.lower()
    if name in {"script", "style", "noscript", "iframe", "svg", "template"}:
        return ""
    if name == "br":
        return "\n"
    if name == "code":
        txt = node.get_text("", strip=True)
        return f"`{txt}`" if txt else ""
    if name in {"strong", "b"}:
        inner = "".join(_render_inline_md(c) for c in node.children).strip()
        return f"**{inner}**" if inner else ""
    if name in {"em", "i"}:
        inner = "".join(_render_inline_md(c) for c in node.children).strip()
        return f"*{inner}*" if inner else ""
    if name == "a":
        inner = "".join(_render_inline_md(c) for c in node.children).strip()
        href = (node.get("href") or "").strip()
        if href and inner and href.startswith(("http://", "https://")):
            return f"[{inner}]({href})"
        return inner or href
    if name == "img":
        alt = (node.get("alt") or "").strip()
        return alt if alt else ""

    return "".join(_render_inline_md(c) for c in node.children)


def html_to_markdown(raw_html: str) -> str:
    """Convert HTML article body into clean, RAG-ready Markdown."""
    if not raw_html:
        return ""
    if "<" not in raw_html and "&" not in raw_html:
        return html_to_clean_text(raw_html)

    soup = BeautifulSoup(raw_html, "html.parser")
    _strip_noise_tags(soup)

    blocks: list[str] = []

    def _walk(parent: Tag) -> None:
        inline_buf: list[str] = []

        def _flush_inline() -> None:
            joined = "".join(inline_buf).strip()
            joined = re.sub(r"[ \t]+", " ", joined)
            if joined:
                blocks.append(joined)
            inline_buf.clear()

        for child in parent.children:
            if isinstance(child, NavigableString):
                text = str(child)
                if text.strip():
                    inline_buf.append(re.sub(r"\s+", " ", text))
                continue
            if not isinstance(child, Tag):
                continue

            name = child.name.lower()
            if name in {"h1", "h2", "h3", "h4", "h5", "h6"}:
                _flush_inline()
                level = min(6, int(name[1]) + 1)  # Demote by 1 under article # Title
                heading = _collapse_ws("".join(_render_inline_md(c) for c in child.children))
                if heading:
                    blocks.append(f"{'#' * level} {heading}")
            elif name == "p":
                _flush_inline()
                para = "".join(_render_inline_md(c) for c in child.children).strip()
                para = re.sub(r"[ \t]+", " ", para)
                if para:
                    blocks.append(para)
            elif name == "pre":
                _flush_inline()
                code_txt = child.get_text("", strip=False).strip("\n")
                if code_txt.strip():
                    blocks.append(f"```\n{code_txt}\n```")
            elif name == "blockquote":
                _flush_inline()
                quote_txt = html_to_clean_text(str(child))
                if quote_txt:
                    quoted = "\n".join(f"> {ln}" for ln in quote_txt.splitlines() if ln.strip())
                    blocks.append(quoted)
            elif name in {"ul", "ol"}:
                _flush_inline()
                list_lines: list[str] = []
                for idx, li in enumerate(child.find_all("li", recursive=False), start=1):
                    item_txt = _collapse_ws("".join(_render_inline_md(c) for c in li.children))
                    if item_txt:
                        prefix = f"{idx}. " if name == "ol" else "- "
                        list_lines.append(f"{prefix}{item_txt}")
                if list_lines:
                    blocks.append("\n".join(list_lines))
            elif name in {"div", "section", "article", "main", "header", "footer", "figure", "body"}:
                _flush_inline()
                _walk(child)
            elif name == "hr":
                _flush_inline()
                blocks.append("---")
            else:
                rendered = _render_inline_md(child)
                if rendered:
                    inline_buf.append(rendered)

        _flush_inline()

    _walk(soup)
    md = "\n\n".join(b for b in blocks if b.strip())
    return re.sub(r"\n{3,}", "\n\n", md).strip()


def build_rag_markdown(
    *,
    title: str,
    feed_title: str,
    url: str,
    author: str,
    published_at: str | None,
    categories: list[str],
    body_markdown: str,
) -> str:
    """Assemble an LLM/RAG-ready Markdown document with structured metadata header."""
    lines = [f"# {title or 'Untitled Article'}", ""]
    if feed_title:
        lines.append(f"- **Feed:** {feed_title}")
    if url:
        lines.append(f"- **URL:** {url}")
    if author:
        lines.append(f"- **Author:** {author}")
    if published_at:
        lines.append(f"- **Published:** {published_at}")
    if categories:
        lines.append(f"- **Categories:** {', '.join(categories)}")

    if body_markdown:
        lines.append("")
        lines.append(body_markdown)

    return "\n".join(lines).strip()


def _normalize_item(
    *,
    feed_title: str,
    feed_url: str,
    requested_url: str,
    feed_format: str,
    title: str,
    url: str,
    author: str,
    published_raw: str | None,
    categories: list[str],
    summary_raw: str,
    content_raw: str,
    output_markdown: bool,
) -> dict[str, Any]:
    clean_title = html_to_clean_text(title)
    clean_url = url.strip()
    if clean_url and not clean_url.startswith(("http://", "https://")):
        clean_url = urljoin(feed_url, clean_url)

    clean_author = _collapse_ws(html_to_clean_text(author))
    published_at = parse_datetime_utc(published_raw)

    # Unique categories preserving order
    seen_cats: set[str] = set()
    clean_cats: list[str] = []
    for c in categories:
        norm = _collapse_ws(c)
        if norm and norm.lower() not in seen_cats:
            seen_cats.add(norm.lower())
            clean_cats.append(norm)

    effective_content_raw = content_raw.strip() if content_raw and content_raw.strip() else summary_raw.strip()
    content_text = html_to_clean_text(effective_content_raw)
    summary_text = html_to_clean_text(summary_raw) if summary_raw else ""
    if not summary_text and content_text:
        summary_text = content_text[:320].rsplit(" ", 1)[0] + ("..." if len(content_text) > 320 else "")

    words = re.findall(r"\b\w+\b", content_text or summary_text)
    word_count = len(words)
    reading_time_min = max(1, math.ceil(word_count / 200)) if word_count > 0 else 0

    content_markdown: str | None = None
    if output_markdown:
        body_md = html_to_markdown(effective_content_raw)
        content_markdown = build_rag_markdown(
            title=clean_title,
            feed_title=feed_title,
            url=clean_url,
            author=clean_author,
            published_at=published_at,
            categories=clean_cats,
            body_markdown=body_md,
        )

    item: dict[str, Any] = {
        "contentHash": compute_content_hash(clean_url, clean_title, feed_url),
        "feedTitle": feed_title,
        "feedUrl": feed_url,
        "requestedUrl": requested_url,
        "feedFormat": feed_format,
        "title": clean_title,
        "url": clean_url,
        "author": clean_author,
        "publishedAt": published_at,
        "categories": clean_cats,
        "summary": summary_text,
        "contentText": content_text,
        "wordCount": word_count,
        "readingTimeMin": reading_time_min,
    }
    if output_markdown:
        item["contentMarkdown"] = content_markdown
    return item


def is_probably_html(content: bytes, content_type: str = "") -> bool:
    """Return True if response payload looks like an HTML document rather than XML/JSON feed."""
    ct = (content_type or "").split(";", 1)[0].strip().lower()
    head = content[:2048].lstrip().lower()

    if head.startswith((b"<rss", b"<feed", b"<rdf:rdf", b"{")):
        return False
    if head.startswith(b"<?xml"):
        # XHTML can start with <?xml, check for <html
        if b"<html" in head and b"<rss" not in head and b"<feed" not in head:
            return True
        return False

    if ct in {"text/html", "application/xhtml+xml"}:
        return True

    return head.startswith((b"<!doctype html", b"<html", b"<head", b"<body"))


def discover_feed_urls(html_bytes: bytes, base_url: str) -> list[str]:
    """Auto-discover RSS, Atom, and JSON Feed URLs from an HTML document's <link rel='alternate'> tags."""
    soup = BeautifulSoup(html_bytes, "html.parser")
    candidates: list[tuple[int, str]] = []

    for link in soup.find_all("link"):
        rel = link.get("rel")
        if not rel:
            continue
        rels = [r.lower() for r in rel] if isinstance(rel, list) else [str(rel).lower()]
        if "alternate" not in rels:
            continue

        href = (link.get("href") or "").strip()
        if not href:
            continue

        mime = (link.get("type") or "").split(";", 1)[0].strip().lower()
        priority = FEED_MIME_PRIORITY.get(mime)
        if priority is None:
            continue

        # For generic application/xml or text/xml, require feed-like hint in href or title
        if priority >= 6:
            hint = f"{href} {link.get('title') or ''}".lower()
            if not any(tok in hint for tok in ("rss", "atom", "feed", "syndication")):
                continue

        resolved = urljoin(base_url, href)
        candidates.append((priority, resolved))

    candidates.sort(key=lambda pair: pair[0])
    seen: set[str] = set()
    ordered: list[str] = []
    for _, url in candidates:
        if url not in seen:
            seen.add(url)
            ordered.append(url)
    return ordered


def _parse_json_feed(
    data: dict[str, Any],
    *,
    feed_url: str,
    requested_url: str,
    output_markdown: bool,
) -> ParsedFeed:
    items_raw = data.get("items")
    if not isinstance(items_raw, list):
        raise FeedParseError("JSON payload is not a valid JSON Feed (missing 'items' list).")

    version = str(data.get("version") or "")
    if "jsonfeed.org" not in version and not data.get("title") and not data.get("home_page_url"):
        raise FeedParseError("JSON payload does not match JSON Feed 1.0/1.1 structure.")

    feed_title = _collapse_ws(str(data.get("title") or feed_url))
    normalized: list[dict[str, Any]] = []

    for entry in items_raw:
        if not isinstance(entry, dict):
            continue
        title = str(entry.get("title") or "")
        url = str(entry.get("url") or entry.get("external_url") or entry.get("id") or "")

        # JSON Feed 1.1 uses `authors` array; 1.0 uses `author` object
        authors_list: list[str] = []
        raw_authors = entry.get("authors")
        if isinstance(raw_authors, list):
            for a in raw_authors:
                if isinstance(a, dict) and a.get("name"):
                    authors_list.append(str(a["name"]))
                elif isinstance(a, str):
                    authors_list.append(a)
        elif isinstance(entry.get("author"), dict) and entry["author"].get("name"):
            authors_list.append(str(entry["author"]["name"]))

        tags = [str(t) for t in (entry.get("tags") or []) if isinstance(t, (str, int, float))]
        published_raw = entry.get("date_published") or entry.get("date_modified")
        summary_raw = str(entry.get("summary") or "")
        content_raw = str(entry.get("content_html") or entry.get("content_text") or summary_raw)

        if not title and not url and not content_raw:
            continue

        normalized.append(
            _normalize_item(
                feed_title=feed_title,
                feed_url=feed_url,
                requested_url=requested_url,
                feed_format="json_feed",
                title=title or summary_raw[:100] or url,
                url=url,
                author=", ".join(authors_list),
                published_raw=str(published_raw) if published_raw else None,
                categories=tags,
                summary_raw=summary_raw,
                content_raw=content_raw,
                output_markdown=output_markdown,
            )
        )

    return ParsedFeed(
        feed_title=feed_title,
        feed_url=feed_url,
        requested_url=requested_url,
        feed_format="json_feed",
        items=normalized,
    )


def _find_child(elem: Any, names: set[str]) -> Any:
    for child in elem:
        if _local_name(child.tag) in names:
            return child
    return None


def _find_children(elem: Any, names: set[str]) -> list[Any]:
    return [child for child in elem if _local_name(child.tag) in names]


def _parse_rss(
    root: Any,
    *,
    feed_url: str,
    requested_url: str,
    output_markdown: bool,
) -> ParsedFeed:
    channel = _find_child(root, {"channel"})
    feed_title = _collapse_ws(_text_of(_find_child(channel, {"title"}))) if channel is not None else ""
    if not feed_title:
        feed_title = feed_url

    # RSS 2.0 puts <item> under <channel>; RSS 1.0/RDF puts <item> directly under <rdf:RDF>
    item_nodes = _find_children(channel, {"item"}) if channel is not None else []
    if not item_nodes:
        item_nodes = _find_children(root, {"item"})

    normalized: list[dict[str, Any]] = []
    for node in item_nodes:
        title = _text_of(_find_child(node, {"title"}))
        link = _text_of(_find_child(node, {"link"}))
        if not link:
            guid_el = _find_child(node, {"guid"})
            guid_txt = _text_of(guid_el)
            if guid_txt.startswith(("http://", "https://")):
                link = guid_txt

        author = _text_of(_find_child(node, {"creator", "author"}))
        pub_raw = _text_of(_find_child(node, {"pubdate", "date", "published", "updated"}))
        categories = [_text_of(c) for c in _find_children(node, {"category"}) if _text_of(c)]

        description = _text_of(_find_child(node, {"description", "summary"}))
        encoded = _text_of(_find_child(node, {"encoded", "content"}))

        if not title and not link and not description and not encoded:
            continue

        normalized.append(
            _normalize_item(
                feed_title=feed_title,
                feed_url=feed_url,
                requested_url=requested_url,
                feed_format="rss",
                title=title or link,
                url=link,
                author=author,
                published_raw=pub_raw or None,
                categories=categories,
                summary_raw=description,
                content_raw=encoded or description,
                output_markdown=output_markdown,
            )
        )

    return ParsedFeed(
        feed_title=feed_title,
        feed_url=feed_url,
        requested_url=requested_url,
        feed_format="rss",
        items=normalized,
    )


def _extract_atom_link(entry: Any) -> str:
    links = _find_children(entry, {"link"})
    fallback = ""
    for lk in links:
        href = (lk.attrib.get("href") or "").strip()
        if not href:
            continue
        rel = (lk.attrib.get("rel") or "alternate").strip().lower()
        if rel == "alternate":
            return href
        if not fallback:
            fallback = href
    return fallback


def _extract_atom_text(elem: Any) -> str:
    if elem is None:
        return ""
    elem_type = (elem.attrib.get("type") or "text").strip().lower()
    if elem_type == "xhtml":
        # Serialize inner XHTML elements
        inner_parts = [DefusedET.tostring(c, encoding="unicode") for c in elem]
        return "".join(inner_parts).strip()
    return (elem.text or "").strip()


def _parse_atom(
    root: Any,
    *,
    feed_url: str,
    requested_url: str,
    output_markdown: bool,
) -> ParsedFeed:
    feed_title = _collapse_ws(_extract_atom_text(_find_child(root, {"title"}))) or feed_url
    entries = _find_children(root, {"entry"})

    normalized: list[dict[str, Any]] = []
    for entry in entries:
        title = _extract_atom_text(_find_child(entry, {"title"}))
        link = _extract_atom_link(entry)
        if not link:
            entry_id = _text_of(_find_child(entry, {"id"}))
            if entry_id.startswith(("http://", "https://")):
                link = entry_id

        authors: list[str] = []
        for auth_el in _find_children(entry, {"author"}):
            name_el = _find_child(auth_el, {"name"})
            val = _text_of(name_el) or _text_of(auth_el)
            if val:
                authors.append(val)

        pub_raw = _text_of(_find_child(entry, {"published"})) or _text_of(
            _find_child(entry, {"updated"})
        )

        categories: list[str] = []
        for cat in _find_children(entry, {"category"}):
            val = (cat.attrib.get("label") or cat.attrib.get("term") or _text_of(cat)).strip()
            if val:
                categories.append(val)

        summary_raw = _extract_atom_text(_find_child(entry, {"summary"}))
        content_raw = _extract_atom_text(_find_child(entry, {"content"}))

        if not title and not link and not summary_raw and not content_raw:
            continue

        normalized.append(
            _normalize_item(
                feed_title=feed_title,
                feed_url=feed_url,
                requested_url=requested_url,
                feed_format="atom",
                title=title or link,
                url=link,
                author=", ".join(authors),
                published_raw=pub_raw or None,
                categories=categories,
                summary_raw=summary_raw,
                content_raw=content_raw or summary_raw,
                output_markdown=output_markdown,
            )
        )

    return ParsedFeed(
        feed_title=feed_title,
        feed_url=feed_url,
        requested_url=requested_url,
        feed_format="atom",
        items=normalized,
    )


def parse_feed(
    content: bytes,
    *,
    feed_url: str,
    requested_url: str | None = None,
    content_type: str = "",
    output_markdown: bool = True,
) -> ParsedFeed:
    """Parse RSS 2.0, RSS 1.0/RDF, Atom 1.0, or JSON Feed 1.1 safely (XXE-immune)."""
    if not content or not content.strip():
        raise FeedParseError("Feed content is empty.")

    req_url = requested_url or feed_url
    stripped = content.lstrip()
    ct_lower = (content_type or "").split(";", 1)[0].strip().lower()

    # JSON Feed detection
    if stripped.startswith(b"{") or ct_lower in {"application/feed+json", "application/json"}:
        try:
            data = json.loads(content.decode("utf-8", errors="replace"))
        except json.JSONDecodeError as exc:
            raise FeedParseError(f"Malformed JSON Feed payload: {exc}") from exc
        if not isinstance(data, dict):
            raise FeedParseError("JSON Feed root must be a JSON object.")
        return _parse_json_feed(
            data,
            feed_url=feed_url,
            requested_url=req_url,
            output_markdown=output_markdown,
        )

    # XML Feed parsing via defusedxml (strictly forbids DTD, entities, and external references)
    try:
        root = DefusedET.fromstring(
            content,
            forbid_dtd=True,
            forbid_entities=True,
            forbid_external=True,
        )
    except DefusedXmlException as exc:
        raise FeedSecurityError(
            f"Rejected unsafe XML payload (DTD/XXE/entity expansion forbidden): {exc}"
        ) from exc
    except Exception as exc:
        raise FeedParseError(f"Malformed XML feed: {exc}") from exc

    root_name = _local_name(root.tag)
    if root_name in {"rss", "rdf"}:
        return _parse_rss(
            root,
            feed_url=feed_url,
            requested_url=req_url,
            output_markdown=output_markdown,
        )
    if root_name == "feed":
        return _parse_atom(
            root,
            feed_url=feed_url,
            requested_url=req_url,
            output_markdown=output_markdown,
        )

    raise FeedParseError(
        f"Unsupported XML root element '<{root.tag}>'. Expected RSS (<rss>/<rdf:RDF>) or Atom (<feed>)."
    )
