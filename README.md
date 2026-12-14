# Reddit Scraper Pro

Full-stack Reddit scraper + analytics dashboard. **Zero dependencies** — only Node.js 22+ built-ins (http, sqlite, crypto). No `npm install` needed.

## Run
```bash
cd reddit-scraper
JWT_SECRET=change-me-to-a-long-random-string node src/server.js
# open http://localhost:4173
```
Register an account in the UI, then scrape.

## Important: Reddit API access (free, 2 minutes)
Reddit blocks unauthenticated scraping from most server IPs (403). For reliable
official API access, create a free Reddit app:
1. Go to https://www.reddit.com/prefs/apps → "create another app"
2. Type: **script**, name: anything, redirect uri: `http://localhost`
3. Copy the client ID (under the app name) and secret
4. Run with:
```bash
REDDIT_CLIENT_ID=xxxx REDDIT_CLIENT_SECRET=yyyy JWT_SECRET=change-me node src/server.js
```
The app then uses official OAuth (`oauth.reddit.com`), respects rate limits,
and caches responses for 5 minutes. Without credentials it tries the public
JSON endpoints and shows a clear error if Reddit blocks the request.

## Features
- **Scrape**: subreddit (hot/new/top/rising/controversial + time filter),
  full-text search (site-wide or in one subreddit), user post history,
  post comments (nested), subreddit info
- **Analytics**: avg/median score, engagement, top authors/subreddits/domains,
  top words, posts-by-hour chart, sentiment (positive/negative/neutral)
- **Collections**: save scrapes into named collections (deduplicated),
  view analytics per collection, export CSV / JSON
- **Scheduled jobs**: auto-scrape every 15 min – 24 h into a collection
- **Keyword watches**: count keyword matches across all saved posts
- **History**: audit log of every scrape
- **Accounts**: register/login, per-user data isolation

## Security
- Passwords: scrypt + per-user salt; sessions: HMAC-signed expiring tokens
- Login rate limit (10/15 min), API rate limit (120/min/user)
- SSRF guard: only `reddit.com` hosts, https only, no redirects, 5 MB cap
- Parameterized SQL everywhere; input validation on every field
- CSP, X-Frame-Options DENY, nosniff, no-referrer headers
- Frontend renders all Reddit text with `textContent` (XSS-safe)
- Body size limit 256 KB; secrets only from environment variables

## Tests
```bash
npm test   # 12 tests: validation, auth, tokens, parsing, analytics, CSV,
           # rate limiter, cache, SSRF guard, full API CRUD + headers
```

## API
| Method | Path | Description |
|---|---|---|
| POST | /api/register, /api/login | Auth |
| POST | /api/scrape | {kind: subreddit/search/user, ...} |
| POST | /api/comments | {subreddit, postId} |
| POST | /api/subreddit-info | {subreddit} |
| GET/POST/DELETE | /api/collections[/:id] | Collections + /export?format=csv\|json |
| GET/POST/DELETE | /api/jobs[/:id] | Scheduled scrapes |
| GET/POST/DELETE | /api/watches[/:id] | Keyword watches |
| GET | /api/history, /api/stats, /api/health | Meta |

## Deploy
Any Node host (Render/Railway/Koyeb/VPS): start command `node src/server.js`,
set `PORT`, `JWT_SECRET`, `REDDIT_CLIENT_ID`, `REDDIT_CLIENT_SECRET`.
SQLite file lives in `data/app.db` (set `DB_PATH` for a persistent disk).

## Universal Scraper (any website + social)
Second tab in the UI. Modes:
- **Any website (auto-extract)**: title/meta/OpenGraph, headings, paragraphs,
  prices, emails, phones, links, images, tables, JSON-LD structured data
- **Custom fields**: your own selectors, e.g. `price = .price`,
  `image = img.main | src`, `links = a | href | all`
  (selectors: tag, .class, #id, tag.class, [attr=value], `div.card h2` chains)
- **List / products**: item selector + per-item fields = records, CSV export
- **Social media link preview**: YouTube (official oEmbed), Instagram,
  Facebook, X, TikTok, LinkedIn, Pinterest, GitHub, Telegram — public
  preview/meta data. Login-walled or private content is NOT scraped.
- **Crawl site**: follow same-domain links up to 50 pages, robots.txt respected
- **RSS/Atom feed**, **sitemap discovery**, **JSON API** with path-lite
  (`data.items[*].title`)
- **Saved scrapers**: name any config, re-run in one click
- Find things not on the page itself: sitemap + crawl discovery, JSON-LD,
  meta tags, feeds, and linked-page crawling surface hidden content.

Extra security for arbitrary URLs: SSRF protection (DNS checked, private/
localhost/metadata IPs blocked, credentials-in-URL blocked), redirect hops
re-validated, 3 MB + 15 s caps, robots.txt respected.
