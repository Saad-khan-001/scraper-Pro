'use strict';
const crypto = require('node:crypto');

// ---------- validation ----------
const SUB_RE = /^[A-Za-z0-9_]{2,21}$/;
const USER_RE = /^[A-Za-z0-9_-]{3,20}$/;
const SORTS = ['hot', 'new', 'top', 'rising', 'controversial'];
const TIMES = ['hour', 'day', 'week', 'month', 'year', 'all'];

function validSubreddit(s) { return typeof s === 'string' && SUB_RE.test(s.replace(/^r\//, '')); }
function cleanSubreddit(s) { return String(s).replace(/^r\//, ''); }
function validUsername(s) { return typeof s === 'string' && USER_RE.test(s.replace(/^u\//, '')); }
function cleanUsername(s) { return String(s).replace(/^u\//, ''); }
function clampLimit(n, def = 25, max = 100) {
  const v = parseInt(n, 10);
  if (!Number.isFinite(v)) return def;
  return Math.min(max, Math.max(1, v));
}

// ---------- auth ----------
function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${hash}`;
}
function verifyPassword(password, stored) {
  const [salt, hash] = String(stored).split(':');
  if (!salt || !hash) return false;
  const test = crypto.scryptSync(password, salt, 64);
  const real = Buffer.from(hash, 'hex');
  return test.length === real.length && crypto.timingSafeEqual(test, real);
}
function signToken(payload, secret, ttlSec = 7 * 24 * 3600) {
  const body = { ...payload, exp: Math.floor(Date.now() / 1000) + ttlSec };
  const data = Buffer.from(JSON.stringify(body)).toString('base64url');
  const sig = crypto.createHmac('sha256', secret).update(data).digest('base64url');
  return `${data}.${sig}`;
}
function verifyToken(token, secret) {
  if (!token || typeof token !== 'string') return null;
  const [data, sig] = token.split('.');
  if (!data || !sig) return null;
  const expect = crypto.createHmac('sha256', secret).update(data).digest('base64url');
  const a = Buffer.from(sig), b = Buffer.from(expect);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    const body = JSON.parse(Buffer.from(data, 'base64url').toString());
    if (!body.exp || body.exp < Math.floor(Date.now() / 1000)) return null;
    return body;
  } catch { return null; }
}

// ---------- reddit data shaping ----------
function shapePost(p) {
  return {
    id: p.id, subreddit: p.subreddit, title: p.title || '', author: p.author || '',
    score: p.score ?? 0, upvoteRatio: p.upvote_ratio ?? null,
    comments: p.num_comments ?? 0, createdUtc: p.created_utc ?? 0,
    url: p.url || '', permalink: p.permalink ? `https://www.reddit.com${p.permalink}` : '',
    selftext: (p.selftext || '').slice(0, 5000), flair: p.link_flair_text || '',
    nsfw: !!p.over_18, stickied: !!p.stickied, locked: !!p.locked,
    domain: p.domain || '', awards: p.total_awards_received ?? 0,
  };
}
function shapeComment(c) {
  return {
    id: c.id, author: c.author || '', body: (c.body || '').slice(0, 5000),
    score: c.score ?? 0, createdUtc: c.created_utc ?? 0,
    permalink: c.permalink ? `https://www.reddit.com${c.permalink}` : '',
  };
}
function parseListing(json) {
  const children = json?.data?.children || [];
  return children.filter(c => c.kind === 't3').map(c => shapePost(c.data));
}
function parseComments(json) {
  if (!Array.isArray(json) || !json[1]) return [];
  const walk = (children, out) => {
    for (const c of children || []) {
      if (c.kind === 't1') {
        out.push(shapeComment(c.data));
        if (c.data.replies?.data?.children) walk(c.data.replies.data.children, out);
      }
    }
    return out;
  };
  return walk(json[1].data?.children, []);
}

// ---------- analytics ----------
const POS = new Set('good great love best amazing awesome excellent happy win success free easy fast beautiful perfect thanks helpful quality'.split(' '));
const NEG = new Set('bad hate worst terrible awful sad fail broken scam slow angry problem issue wrong stupid useless boring'.split(' '));
const STOP = new Set('the a an and or of to in is it for on with as at by this that from be are was were i you he she we they my your his her our their me him them us not but if so than then there here what when where who how all any can will just'.split(' '));

function sentiment(text) {
  let s = 0;
  for (const w of String(text).toLowerCase().match(/[a-z']+/g) || []) {
    if (POS.has(w)) s++; else if (NEG.has(w)) s--;
  }
  return s;
}
function analyze(posts) {
  const n = posts.length;
  if (!n) return { count: 0 };
  const scores = posts.map(p => p.score).sort((a, b) => a - b);
  const sum = a => a.reduce((x, y) => x + y, 0);
  const authors = {}, subs = {}, words = {}, hours = Array(24).fill(0), domains = {};
  let sent = 0, pos = 0, neg = 0, neu = 0;
  for (const p of posts) {
    authors[p.author] = (authors[p.author] || 0) + 1;
    subs[p.subreddit] = (subs[p.subreddit] || 0) + 1;
    domains[p.domain] = (domains[p.domain] || 0) + 1;
    if (p.createdUtc) hours[new Date(p.createdUtc * 1000).getUTCHours()]++;
    const s = sentiment(p.title + ' ' + p.selftext);
    sent += s; if (s > 0) pos++; else if (s < 0) neg++; else neu++;
    for (const w of (p.title || '').toLowerCase().match(/[a-z]{3,}/g) || []) {
      if (!STOP.has(w)) words[w] = (words[w] || 0) + 1;
    }
  }
  const top = (obj, k = 10) => Object.entries(obj).sort((a, b) => b[1] - a[1]).slice(0, k)
    .map(([name, count]) => ({ name, count }));
  return {
    count: n,
    totalScore: sum(scores), avgScore: +(sum(scores) / n).toFixed(1),
    medianScore: scores[Math.floor(n / 2)], maxScore: scores[n - 1], minScore: scores[0],
    totalComments: sum(posts.map(p => p.comments)),
    avgComments: +(sum(posts.map(p => p.comments)) / n).toFixed(1),
    engagement: sum(scores) + sum(posts.map(p => p.comments)),
    topAuthors: top(authors), topSubreddits: top(subs), topDomains: top(domains),
    topWords: top(words, 20), hoursUtc: hours,
    sentiment: { score: sent, positive: pos, negative: neg, neutral: neu },
    nsfw: posts.filter(p => p.nsfw).length,
    topPost: posts.reduce((a, b) => (b.score > a.score ? b : a)),
  };
}

// ---------- export ----------
function csvEscape(v) {
  const s = String(v ?? '');
  return /[",\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
}
function postsToCsv(posts) {
  const cols = ['id', 'subreddit', 'title', 'author', 'score', 'upvoteRatio', 'comments',
    'createdUtc', 'url', 'permalink', 'flair', 'nsfw', 'domain', 'awards'];
  const lines = [cols.join(',')];
  for (const p of posts) lines.push(cols.map(c => csvEscape(p[c])).join(','));
  return lines.join('\n');
}

// ---------- rate limiter ----------
class RateLimiter {
  constructor(max, windowMs) { this.max = max; this.windowMs = windowMs; this.hits = new Map(); }
  allow(key) {
    const now = Date.now();
    const arr = (this.hits.get(key) || []).filter(t => now - t < this.windowMs);
    if (arr.length >= this.max) { this.hits.set(key, arr); return false; }
    arr.push(now); this.hits.set(key, arr); return true;
  }
}

// ---------- cache ----------
class TtlCache {
  constructor(ttlMs = 5 * 60 * 1000, max = 200) { this.ttl = ttlMs; this.max = max; this.map = new Map(); }
  get(k) {
    const e = this.map.get(k);
    if (!e) return null;
    if (Date.now() - e.at > this.ttl) { this.map.delete(k); return null; }
    return e.value;
  }
  set(k, v) {
    if (this.map.size >= this.max) this.map.delete(this.map.keys().next().value);
    this.map.set(k, { at: Date.now(), value: v });
  }
}

module.exports = {
  SORTS, TIMES, validSubreddit, cleanSubreddit, validUsername, cleanUsername, clampLimit,
  hashPassword, verifyPassword, signToken, verifyToken,
  shapePost, shapeComment, parseListing, parseComments,
  sentiment, analyze, postsToCsv, csvEscape, RateLimiter, TtlCache,
};
