# RSS & News Multi-Feed Aggregator for AI/RAG

Fast, browserless Apify Actor that aggregates **RSS 2.0**, **RSS 1.0/RDF**, **Atom 1.0**, and **JSON Feed 1.1** streams — or auto-discovers feeds directly from website URLs — and normalizes every article into **structured JSON** and **LLM/RAG-ready Markdown** with cross-feed deduplication, keyword/recency filtering, and strict XXE + per-hop SSRF security.

Built for **AI engineers, RAG pipelines, n8n / Make / Zapier automations, MCP toolchains, market intelligence monitors, and newsroom aggregators** that need clean, deduplicated news feeds at predictable penny-scale cost (`$0.002/feed` = `$2 per 1,000 feeds`).

---

## Key Features

- **Universal Feed Support + Auto-Discovery:** Parses RSS 2.0, Atom 1.0, and JSON Feed 1.1 natively. Pass a plain homepage URL and the Actor automatically discovers `<link rel="alternate" type="application/rss+xml|application/atom+xml|application/feed+json">` tags.
- **LLM & RAG-Ready Markdown (`contentMarkdown`):** Every article includes a clean Markdown document with a structured metadata header (Feed, URL, Author, Published UTC, Categories) and cleaned body prose, links, headings, lists, blockquotes, and code blocks — ready for vector stores, chunkers, and LLM context windows.
- **Cross-Feed Deduplication (`contentHash`):** Generates a deterministic SHA-256 hash from canonical URLs (stripping `utm_*`, `fbclid`, `gclid`, and URL fragments) to eliminate duplicates across overlapping news sources.
- **Precision Filtering:** Filter by include `keywords`, `excludeKeywords`, recency (`sinceHours`), and `maxItemsPerFeed`.
- **Hardened Security (XXE & SSRF Safe):**
  - XML parsed exclusively through `defusedxml` (strictly blocks DTD, XXE external entities, and billion-laughs expansion attacks).
  - Per-hop DNS SSRF guard validates every request and redirect hop, blocking loopback, RFC 1918, CGNAT (`100.64.0.0/10`), link-local / cloud metadata (`169.254.0.0/16`), IPv6 ULA/link-local, non-HTTP(S) schemes, and embedded credentials.
  - Streaming 5 MB byte cap per feed and optional `robots.txt` compliance (`respectRobotsTxt: true`).
- **Fair Pay-Per-Event Billing:** Charged **`$0.002`** (`feed-processed`) **only** when a feed parses successfully with at least 1 article. Errors, 404s, empty feeds, robots-disallowed URLs, XXE payloads, and SSRF-blocked hosts cost **`$0`**.

---

## Input Example

```json
{
  "feedUrls": [
    "https://hnrss.org/frontpage",
    "https://github.blog/feed/"
  ],
  "maxItemsPerFeed": 25,
  "keywords": ["AI", "LLM", "Python", "security"],
  "excludeKeywords": ["sponsored"],
  "sinceHours": 48,
  "deduplicate": true,
  "outputMarkdown": true,
  "respectRobotsTxt": true,
  "maxConcurrency": 5
}
```

---

## Output Example

```json
{
  "contentHash": "8f2a9c4b1e7d6c5a3f0b2e1d9a4c7f6e8b3d1a2c4e5f6a7b8c9d0e1f2a3b4c5d",
  "feedTitle": "The GitHub Blog",
  "feedUrl": "https://github.blog/feed/",
  "requestedUrl": "https://github.blog/feed/",
  "feedFormat": "rss",
  "title": "How Engineering Teams Build Reliable AI Workflows",
  "url": "https://github.blog/ai-and-ml/reliable-ai-workflows/",
  "author": "GitHub Engineering",
  "publishedAt": "2026-12-06T16:00:00Z",
  "categories": ["AI & ML", "Engineering"],
  "summary": "Practical patterns for grounding LLM agents in fresh, structured technical feeds.",
  "contentText": "Practical patterns for grounding LLM agents in fresh, structured technical feeds...",
  "contentMarkdown": "# How Engineering Teams Build Reliable AI Workflows\n\n- **Feed:** The GitHub Blog\n- **URL:** https://github.blog/ai-and-ml/reliable-ai-workflows/\n- **Author:** GitHub Engineering\n- **Published:** 2026-12-06T16:00:00Z\n- **Categories:** AI & ML, Engineering\n\nPractical patterns for grounding LLM agents in fresh, structured technical feeds...",
  "wordCount": 640,
  "readingTimeMin": 4
}
```

A run-level KPI summary (`totalFeedsRequested`, `feedsSucceeded`, `feedsFailedOrEmpty`, `totalRawItems`, `totalItemsPushed`, `duplicatesRemoved`, `chargedEvents`, `durationMs`, and per-feed diagnostics) is also saved in the default Key-Value Store under record **`SUMMARY`**.

---

## Pricing (Pay-Per-Event)

| Event | Price (USD) | Effective Rate | When Charged |
| :--- | :---: | :---: | :--- |
| `feed-processed` | **$0.002** | **$2.00 / 1,000 feeds** | Once per feed successfully parsed with ≥1 article |
| `apify-actor-start` | $0.00005 | One-time per run | Actor initialization |

> **Zero-charge guarantee:** Unreachable feeds, HTTP 4xx/5xx responses, malformed XML/JSON, XXE payloads, empty feeds (0 items), `robots.txt`-disallowed paths, and SSRF-blocked URLs are never billed.

---

## Use Cases

- **RAG & Vector Database Ingestion:** Schedule hourly runs and pipe `contentMarkdown` + `contentHash` directly into Pinecone, Qdrant, pgvector, or Weaviate with zero duplicate chunks.
- **AI Agents & MCP Servers:** Give autonomous research or market-monitoring agents live, clean, token-efficient news digests via the Apify MCP Server.
- **n8n / Make / Zapier Workflows:** Monitor dozens of competitor blogs, security advisories, release notes, and industry RSS feeds in a single run and route keyword-matched articles to Slack, Notion, Discord, or email digests.
- **Daily Executive Briefings:** Combine `sinceHours: 24` with `keywords` to feed only fresh, relevant articles into an LLM summarization step.

---

## Scope & Compliance

- Processes **publicly accessible HTTP(S)** RSS, Atom, JSON Feed, and website URLs only.
- Respects `robots.txt` by default (`respectRobotsTxt: true`).
- Does not bypass paywalls, login walls, or access controls.
