'use strict';
// Reddit client. Uses official OAuth (client-credentials) when
// REDDIT_CLIENT_ID + REDDIT_CLIENT_SECRET are set; otherwise the public
// JSON endpoints with a descriptive User-Agent. Only reddit.com hosts are
// ever contacted (SSRF guard), responses are size-capped, and 429/5xx are
// retried with backoff while respecting Retry-After.
const { parseListing, parseComments, TtlCache } = require('./core');

const UA = process.env.REDDIT_USER_AGENT ||
  'web:reddit-scraper-pro:1.0 (personal research tool)';
const cache = new TtlCache(5 * 60 * 1000);
let oauthToken = null, oauthExpiry = 0;

async function getOAuthToken(fetchFn) {
  const id = process.env.REDDIT_CLIENT_ID, secret = process.env.REDDIT_CLIENT_SECRET;
  if (!id || !secret) return null;
  if (oauthToken && Date.now() < oauthExpiry) return oauthToken;
  const res = await fetchFn('https://www.reddit.com/api/v1/access_token', {
    method: 'POST',
    headers: {
      Authorization: 'Basic ' + Buffer.from(`${id}:${secret}`).toString('base64'),
      'Content-Type': 'application/x-www-form-urlencoded',
      'User-Agent': UA,
    },
    body: 'grant_type=client_credentials',
  });
  if (!res.ok) throw new Error(`Reddit OAuth failed (${res.status}). Check REDDIT_CLIENT_ID/SECRET.`);
  const j = await res.json();
  oauthToken = j.access_token;
  oauthExpiry = Date.now() + (j.expires_in - 60) * 1000;
  return oauthToken;
}

function assertRedditUrl(url) {
  const u = new URL(url);
  if (!['www.reddit.com', 'oauth.reddit.com', 'old.reddit.com'].includes(u.hostname)) {
    throw new Error('Blocked non-Reddit host: ' + u.hostname);
  }
  if (u.protocol !== 'https:') throw new Error('Only https allowed');
  return u;
}

async function redditGet(path, { fetchFn = fetch, useCache = true } = {}) {
  const token = await getOAuthToken(fetchFn);
  const base = token ? 'https://oauth.reddit.com' : 'https://www.reddit.com';
  const url = assertRedditUrl(base + path).toString();
  if (useCache) { const hit = cache.get(url); if (hit) return { data: hit, cached: true }; }
  let lastErr;
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      const res = await fetchFn(url, {
        headers: {
          'User-Agent': UA, Accept: 'application/json',
          ...(token ? { Authorization: `Bearer ${token}` } : {}),
        },
        redirect: 'error',
      });
      if (res.status === 429 || res.status >= 500) {
        const wait = Math.min(8000, (parseInt(res.headers.get('retry-after') || '1', 10) || 1) * 1000 * (attempt + 1));
        await new Promise(r => setTimeout(r, wait));
        lastErr = new Error(`Reddit rate-limited/unavailable (${res.status})`);
        continue;
      }
      if (res.status === 403 || res.status === 401) {
        throw new Error('Reddit blocked this request (403). Set REDDIT_CLIENT_ID + REDDIT_CLIENT_SECRET ' +
          '(free app at reddit.com/prefs/apps) for reliable official API access.');
      }
      if (res.status === 404) throw new Error('Not found on Reddit (404) — check the subreddit/username.');
      if (!res.ok) throw new Error(`Reddit request failed (${res.status})`);
      const text = await res.text();
      if (text.length > 5 * 1024 * 1024) throw new Error('Reddit response too large');
      const data = JSON.parse(text);
      if (useCache) cache.set(url, data);
      return { data, cached: false };
    } catch (e) {
      if (/blocked|Not found|OAuth/.test(e.message)) throw e;
      lastErr = e;
      await new Promise(r => setTimeout(r, 500 * (attempt + 1)));
    }
  }
  throw lastErr || new Error('Reddit request failed');
}

async function scrapeSubreddit(sub, sort = 'hot', limit = 25, time = 'day', opts = {}) {
  const q = new URLSearchParams({ limit: String(limit), raw_json: '1' });
  if (sort === 'top' || sort === 'controversial') q.set('t', time);
  const { data, cached } = await redditGet(`/r/${encodeURIComponent(sub)}/${sort}.json?${q}`, opts);
  return { posts: parseListing(data), cached };
}
async function searchReddit(query, sub = '', sort = 'relevance', limit = 25, time = 'all', opts = {}) {
  const q = new URLSearchParams({ q: query, sort, limit: String(limit), t: time, raw_json: '1' });
  let path;
  if (sub) { q.set('restrict_sr', '1'); path = `/r/${encodeURIComponent(sub)}/search.json?${q}`; }
  else path = `/search.json?${q}`;
  const { data, cached } = await redditGet(path, opts);
  return { posts: parseListing(data), cached };
}
async function scrapeUser(username, limit = 25, opts = {}) {
  const q = new URLSearchParams({ limit: String(limit), raw_json: '1' });
  const { data, cached } = await redditGet(`/user/${encodeURIComponent(username)}/submitted.json?${q}`, opts);
  return { posts: parseListing(data), cached };
}
async function scrapeComments(sub, postId, limit = 100, opts = {}) {
  const q = new URLSearchParams({ limit: String(limit), raw_json: '1', sort: 'top' });
  const { data, cached } = await redditGet(
    `/r/${encodeURIComponent(sub)}/comments/${encodeURIComponent(postId)}.json?${q}`, opts);
  return { comments: parseComments(data), cached };
}
async function subredditInfo(sub, opts = {}) {
  const { data } = await redditGet(`/r/${encodeURIComponent(sub)}/about.json?raw_json=1`, opts);
  const d = data.data || {};
  return {
    name: d.display_name, title: d.title, subscribers: d.subscribers,
    activeUsers: d.active_user_count, description: (d.public_description || '').slice(0, 1000),
    createdUtc: d.created_utc, nsfw: !!d.over18,
  };
}

module.exports = { redditGet, scrapeSubreddit, searchReddit, scrapeUser, scrapeComments, subredditInfo, assertRedditUrl };
