# RSS & News Multi-Feed Aggregator for AI/RAG

Stop maintaining fragile XML parsers, duplicate news rows, and dirty HTML chunks in your AI pipelines. This browserless Apify Actor aggregates **RSS 2.0, RSS 1.0/RDF, Atom 1.0, and JSON Feed 1.1** streams (or auto-discovers feeds from plain homepage URLs) and outputs **deduplicated JSON** and **LLM/RAG-ready Markdown** in under 60 seconds at **$0.002/feed**.

Built for **AI engineers, RAG pipelines, MCP agents, n8n/Make/Zapier developers, and market intelligence teams**.

[Run on Apify Store](https://apify.com/pabloian92/rss-news-llm-aggregator) | [GitHub Source](https://github.com/PabloIan92/rss-news-llm-aggregator)

## Quickstart (Copy-Paste in Under 60 Seconds)

Run synchronously via the Apify REST API (or click **Try for free** on the [Apify Actor page](https://apify.com/pabloian92/rss-news-llm-aggregator)):

```bash
curl -X POST "https://api.apify.com/v2/acts/pabloian92~rss-news-llm-aggregator/run-sync-get-dataset-items?token=YOUR_APIFY_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "feedUrls": ["https://hnrss.org/frontpage", "https://github.blog/feed/"],
    "maxItemsPerFeed": 25,
    "keywords": ["AI", "LLM", "Python", "security"],
    "excludeKeywords": ["sponsored"],
    "sinceHours": 48,
    "deduplicate": true,
    "outputMarkdown": true,
    "respectRobotsTxt": true
  }'
```

Or run via the Apify CLI:

```bash
apify call pabloian92/rss-news-llm-aggregator --input='{"feedUrls":["https://hnrss.org/frontpage","https://github.blog/feed/"],"sinceHours":24,"outputMarkdown":true}'
```

## Key Capabilities

- **3 feed standards + automatic feed discovery:** Parses RSS 2.0 / 1.0 (RDF), Atom 1.0, and JSON Feed 1.1 natively. Pass a plain website homepage URL and the Actor automatically discovers alternate RSS, Atom, and JSON Feed link tags.
- **LLM & RAG-ready Markdown (`contentMarkdown`):** Every article includes a clean Markdown document with structured metadata (Feed, URL, Author, Published UTC, Categories) and cleaned body prose, links, headings, lists, blockquotes, and code blocks for vector stores and context windows.
- **Deterministic cross-feed deduplication (`contentHash`):** Computes a SHA-256 hash from canonical URLs (stripping `utm_*`, `fbclid`, `gclid`, and URL fragments) so overlapping feeds never produce duplicate RAG chunks.
- **Precision filtering:** Filter server-side by `keywords`, `excludeKeywords`, recency (`sinceHours`), and `maxItemsPerFeed`.
- **Verified parser & security core:** Covered by **20 automated unit tests** (`pytest`) validating RSS/Atom/JSON Feed parsing, auto-discovery, deduplication, keyword/recency filtering, XXE rejection, and SSRF protection.
- **Run-level `SUMMARY` KPI report:** Stores `totalFeedsRequested`, `feedsSucceeded`, `feedsFailedOrEmpty`, `totalRawItems`, `totalItemsPushed`, `duplicatesRemoved`, `chargedEvents`, and `durationMs` in the Key-Value Store under `SUMMARY`.

## Sample JSON Output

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

## Transparent Pay-Per-Event Pricing & ROI

| Event | Price (USD) | Effective Rate | When Charged |
| :--- | :---: | :---: | :--- |
| `feed-processed` | **$0.002** | $2.00 per 1,000 feeds | Once per feed successfully parsed with at least 1 article |
| `apify-actor-start` | **$0.00005** | One-time per run | Actor run initialization |

- **Manual vs. Automated ROI:** Building and maintaining your own XXE-safe XML/Atom/JSON Feed parser, HTML-to-Markdown cleaner, URL canonicalizer, and cron runner takes days of engineering time. Polling 100 feeds daily costs **$0.20/day** (`$6/month`) with zero servers to maintain.
- **Apify Free Tier:** Apify's free tier ($5/month platform credit) covers up to **2,450+ processed feeds per month**.
- **Zero-charge guarantee on failures:** HTTP 4xx/5xx errors, malformed XML/JSON, XXE payloads, empty feeds (0 articles), `robots.txt`-disallowed URLs, and SSRF-blocked hosts cost **$0**.

## Security, Zero-Credentials & Privacy

- **Zero-credentials & read-only:** Reads only publicly accessible HTTP(S) RSS, Atom, JSON Feed, and website URLs. Never bypasses paywalls, logins, or access controls.
- **XXE & SSRF hardened:** All XML is parsed exclusively through `defusedxml` (blocking DTDs, external entities, and billion-laughs expansion attacks). A per-hop DNS SSRF guard validates every request and redirect hop against loopback addresses, RFC1918 private networks, RFC 6598 CGNAT ranges, link-local and cloud metadata endpoints, IPv6 ULA/link-local ranges, non-HTTP(S) schemes, and embedded URL credentials.
- **Streaming cap & `robots.txt` compliance:** Enforces a 5 MB streaming byte cap per feed, respects `robots.txt` by default (`respectRobotsTxt: true`), and runs statelessly with no data stored externally outside your Apify Dataset.

## FAQ & Limitations

### Does this Actor fetch full paywalled article bodies if a feed only publishes summaries?
No. It extracts and normalizes the exact content published in the feed (`content:encoded`, `content`, `description`, `summary`) into clean `contentText` and `contentMarkdown`. It does not bypass paywalls or scrape gated article pages.

### How does cross-feed deduplication handle tracking parameters like `utm_source`?
Before hashing, the Actor canonicalizes each item URL by stripping `utm_*`, `fbclid`, `gclid`, and `#` fragments, then computes a SHA-256 `contentHash`. Duplicate stories syndicated across multiple feeds are dropped automatically when `deduplicate: true`.

### What happens if one feed in a 50-feed batch times out or returns invalid XML?
The Actor isolates errors per feed, records diagnostic details in the `SUMMARY` Key-Value Store object, continues processing the remaining feeds, and charges **$0** for the failed feed.
