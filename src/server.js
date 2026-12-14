'use strict';
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { DatabaseSync } = require('node:sqlite');
const core = require('./core');
const reddit = require('./reddit');
const web = require('./web');

const PORT = process.env.PORT || 4173;
const SECRET = process.env.JWT_SECRET || crypto.randomBytes(32).toString('hex');
if (!process.env.JWT_SECRET) console.warn('[warn] JWT_SECRET not set — using a temporary secret (logins reset on restart).');
const DB_PATH = process.env.DB_PATH || path.join(__dirname, '..', 'data', 'app.db');
fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });
const db = new DatabaseSync(DB_PATH);
db.exec(`
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE, pass TEXT, created INTEGER);
CREATE TABLE IF NOT EXISTS collections(id INTEGER PRIMARY KEY, user_id INTEGER, name TEXT, created INTEGER);
CREATE TABLE IF NOT EXISTS posts(id TEXT, collection_id INTEGER, user_id INTEGER, data TEXT, saved INTEGER,
  PRIMARY KEY(id, collection_id));
CREATE TABLE IF NOT EXISTS jobs(id INTEGER PRIMARY KEY, user_id INTEGER, kind TEXT, params TEXT,
  interval_min INTEGER, enabled INTEGER DEFAULT 1, last_run INTEGER, last_count INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS watches(id INTEGER PRIMARY KEY, user_id INTEGER, keyword TEXT, subreddit TEXT, created INTEGER);
CREATE TABLE IF NOT EXISTS history(id INTEGER PRIMARY KEY, user_id INTEGER, action TEXT, detail TEXT, count INTEGER, at INTEGER);
CREATE TABLE IF NOT EXISTS scrapers(id INTEGER PRIMARY KEY, user_id INTEGER, name TEXT, config TEXT, created INTEGER);
`);

const loginLimiter = new core.RateLimiter(10, 15 * 60 * 1000);
const apiLimiter = new core.RateLimiter(120, 60 * 1000);

function send(res, code, body, type = 'application/json') {
  const data = type === 'application/json' ? JSON.stringify(body) : body;
  res.writeHead(code, {
    'Content-Type': type + '; charset=utf-8',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
    'Content-Security-Policy': "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'",
  });
  res.end(data);
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0; const chunks = [];
    req.on('data', c => { size += c.length; if (size > 256 * 1024) { reject(new Error('Body too large')); req.destroy(); } else chunks.push(c); });
    req.on('end', () => {
      try { resolve(chunks.length ? JSON.parse(Buffer.concat(chunks).toString()) : {}); }
      catch { reject(new Error('Invalid JSON')); }
    });
    req.on('error', reject);
  });
}
function authUser(req) {
  const h = req.headers.authorization || '';
  const token = h.startsWith('Bearer ') ? h.slice(7) : null;
  const body = core.verifyToken(token, SECRET);
  return body ? { id: body.sub, username: body.username } : null;
}
function logHistory(userId, action, detail, count) {
  db.prepare('INSERT INTO history(user_id,action,detail,count,at) VALUES(?,?,?,?,?)')
    .run(userId, action, String(detail).slice(0, 200), count || 0, Date.now());
}
function savePosts(userId, collectionId, posts) {
  const stmt = db.prepare('INSERT OR REPLACE INTO posts(id,collection_id,user_id,data,saved) VALUES(?,?,?,?,?)');
  let saved = 0;
  for (const p of posts) { stmt.run(p.id, collectionId, userId, JSON.stringify(p), Date.now()); saved++; }
  return saved;
}
function getCollectionPosts(userId, collectionId) {
  return db.prepare('SELECT data FROM posts WHERE user_id=? AND collection_id=? ORDER BY saved DESC')
    .all(userId, collectionId).map(r => JSON.parse(r.data));
}

async function runScrape(userId, kind, params) {
  let posts = [], label = '';
  if (kind === 'subreddit') {
    if (!core.validSubreddit(params.subreddit)) throw new Error('Invalid subreddit name');
    const sort = core.SORTS.includes(params.sort) ? params.sort : 'hot';
    const time = core.TIMES.includes(params.time) ? params.time : 'day';
    ({ posts } = await reddit.scrapeSubreddit(core.cleanSubreddit(params.subreddit), sort,
      core.clampLimit(params.limit), time));
    label = `r/${core.cleanSubreddit(params.subreddit)} ${sort}`;
  } else if (kind === 'search') {
    const q = String(params.query || '').slice(0, 200).trim();
    if (!q) throw new Error('Search query required');
    const sub = params.subreddit && core.validSubreddit(params.subreddit) ? core.cleanSubreddit(params.subreddit) : '';
    ({ posts } = await reddit.searchReddit(q, sub, 'relevance', core.clampLimit(params.limit),
      core.TIMES.includes(params.time) ? params.time : 'all'));
    label = `search "${q}"${sub ? ' in r/' + sub : ''}`;
  } else if (kind === 'user') {
    if (!core.validUsername(params.username)) throw new Error('Invalid username');
    ({ posts } = await reddit.scrapeUser(core.cleanUsername(params.username), core.clampLimit(params.limit)));
    label = `u/${core.cleanUsername(params.username)}`;
  } else throw new Error('Unknown scrape kind');
  logHistory(userId, 'scrape', label, posts.length);
  return { posts, label, analytics: core.analyze(posts) };
}

// scheduled jobs runner
setInterval(async () => {
  const now = Date.now();
  const jobs = db.prepare('SELECT * FROM jobs WHERE enabled=1').all();
  for (const job of jobs) {
    if (job.last_run && now - job.last_run < job.interval_min * 60 * 1000) continue;
    try {
      const params = JSON.parse(job.params);
      const { posts } = await runScrape(job.user_id, job.kind, params);
      if (params.collectionId) savePosts(job.user_id, params.collectionId, posts);
      db.prepare('UPDATE jobs SET last_run=?, last_count=? WHERE id=?').run(now, posts.length, job.id);
    } catch (e) {
      db.prepare('UPDATE jobs SET last_run=? WHERE id=?').run(now, job.id);
      logHistory(job.user_id, 'job-error', e.message, 0);
    }
  }
}, 60 * 1000).unref();

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://localhost');
  const p = url.pathname;
  try {
    if (p === '/' || p === '/index.html') {
      return send(res, 200, fs.readFileSync(path.join(__dirname, '..', 'public', 'index.html'), 'utf8'), 'text/html');
    }
    if (p === '/api/health') return send(res, 200, { ok: true, oauth: !!(process.env.REDDIT_CLIENT_ID && process.env.REDDIT_CLIENT_SECRET) });

    if (p === '/api/register' && req.method === 'POST') {
      const { username, password } = await readBody(req);
      if (!core.validUsername(username || '')) return send(res, 400, { error: 'Username 3-20 chars, letters/numbers/_/-' });
      if (!password || password.length < 8) return send(res, 400, { error: 'Password must be 8+ characters' });
      try {
        const r = db.prepare('INSERT INTO users(username,pass,created) VALUES(?,?,?)')
          .run(username, core.hashPassword(password), Date.now());
        const token = core.signToken({ sub: Number(r.lastInsertRowid), username }, SECRET);
        return send(res, 201, { token, username });
      } catch { return send(res, 409, { error: 'Username already taken' }); }
    }
    if (p === '/api/login' && req.method === 'POST') {
      const ip = req.socket.remoteAddress || 'x';
      if (!loginLimiter.allow(ip)) return send(res, 429, { error: 'Too many login attempts, wait 15 minutes' });
      const { username, password } = await readBody(req);
      const user = db.prepare('SELECT * FROM users WHERE username=?').get(username || '');
      if (!user || !core.verifyPassword(password || '', user.pass)) {
        return send(res, 401, { error: 'Wrong username or password' });
      }
      return send(res, 200, { token: core.signToken({ sub: user.id, username: user.username }, SECRET), username: user.username });
    }

    const user = authUser(req);
    if (!user) return send(res, 401, { error: 'Login required' });
    if (!apiLimiter.allow('u' + user.id)) return send(res, 429, { error: 'Rate limit: 120 requests/minute' });

    if (p === '/api/scrape' && req.method === 'POST') {
      const body = await readBody(req);
      const result = await runScrape(user.id, body.kind, body);
      let saved = 0;
      if (body.collectionId) {
        const col = db.prepare('SELECT id FROM collections WHERE id=? AND user_id=?').get(body.collectionId, user.id);
        if (col) saved = savePosts(user.id, body.collectionId, result.posts);
      }
      return send(res, 200, { ...result, saved });
    }
    if (p === '/api/comments' && req.method === 'POST') {
      const { subreddit, postId, limit } = await readBody(req);
      if (!core.validSubreddit(subreddit || '') || !/^[a-z0-9]{4,10}$/i.test(postId || '')) {
        return send(res, 400, { error: 'Invalid subreddit or post id' });
      }
      const { comments } = await reddit.scrapeComments(core.cleanSubreddit(subreddit), postId, core.clampLimit(limit, 100, 500));
      logHistory(user.id, 'comments', `${subreddit}/${postId}`, comments.length);
      return send(res, 200, { comments, count: comments.length });
    }
    if (p === '/api/subreddit-info' && req.method === 'POST') {
      const { subreddit } = await readBody(req);
      if (!core.validSubreddit(subreddit || '')) return send(res, 400, { error: 'Invalid subreddit' });
      return send(res, 200, await reddit.subredditInfo(core.cleanSubreddit(subreddit)));
    }
    if (p === '/api/collections' && req.method === 'GET') {
      const rows = db.prepare(`SELECT c.*, COUNT(p.id) AS n FROM collections c
        LEFT JOIN posts p ON p.collection_id=c.id WHERE c.user_id=? GROUP BY c.id ORDER BY c.created DESC`).all(user.id);
      return send(res, 200, { collections: rows });
    }
    if (p === '/api/collections' && req.method === 'POST') {
      const { name } = await readBody(req);
      if (!name || String(name).length > 80) return send(res, 400, { error: 'Name required (max 80 chars)' });
      const r = db.prepare('INSERT INTO collections(user_id,name,created) VALUES(?,?,?)').run(user.id, String(name), Date.now());
      return send(res, 201, { id: Number(r.lastInsertRowid), name });
    }
    const colMatch = p.match(/^\/api\/collections\/(\d+)(\/export)?$/);
    if (colMatch) {
      const id = Number(colMatch[1]);
      const col = db.prepare('SELECT * FROM collections WHERE id=? AND user_id=?').get(id, user.id);
      if (!col) return send(res, 404, { error: 'Collection not found' });
      if (req.method === 'DELETE' && !colMatch[2]) {
        db.prepare('DELETE FROM posts WHERE collection_id=?').run(id);
        db.prepare('DELETE FROM collections WHERE id=?').run(id);
        return send(res, 200, { deleted: true });
      }
      const posts = getCollectionPosts(user.id, id);
      if (colMatch[2]) {
        const format = url.searchParams.get('format') || 'csv';
        if (format === 'json') {
          res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Disposition': `attachment; filename="collection-${id}.json"` });
          return res.end(JSON.stringify(posts, null, 2));
        }
        res.writeHead(200, { 'Content-Type': 'text/csv; charset=utf-8', 'Content-Disposition': `attachment; filename="collection-${id}.csv"` });
        return res.end(core.postsToCsv(posts));
      }
      return send(res, 200, { collection: col, posts, analytics: core.analyze(posts) });
    }
    if (p === '/api/jobs' && req.method === 'GET') {
      return send(res, 200, { jobs: db.prepare('SELECT * FROM jobs WHERE user_id=? ORDER BY id DESC').all(user.id) });
    }
    if (p === '/api/jobs' && req.method === 'POST') {
      const body = await readBody(req);
      const interval = Math.min(1440, Math.max(15, parseInt(body.intervalMin, 10) || 60));
      if (!['subreddit', 'search', 'user'].includes(body.kind)) return send(res, 400, { error: 'Invalid kind' });
      const r = db.prepare('INSERT INTO jobs(user_id,kind,params,interval_min) VALUES(?,?,?,?)')
        .run(user.id, body.kind, JSON.stringify(body.params || {}), interval);
      return send(res, 201, { id: Number(r.lastInsertRowid), intervalMin: interval });
    }
    const jobMatch = p.match(/^\/api\/jobs\/(\d+)$/);
    if (jobMatch && req.method === 'DELETE') {
      db.prepare('DELETE FROM jobs WHERE id=? AND user_id=?').run(Number(jobMatch[1]), user.id);
      return send(res, 200, { deleted: true });
    }
    if (p === '/api/watches' && req.method === 'GET') {
      const watches = db.prepare('SELECT * FROM watches WHERE user_id=?').all(user.id);
      const all = db.prepare('SELECT data FROM posts WHERE user_id=?').all(user.id).map(r => JSON.parse(r.data));
      const withMatches = watches.map(w => ({
        ...w,
        matches: all.filter(post =>
          (post.title + ' ' + post.selftext).toLowerCase().includes(w.keyword.toLowerCase()) &&
          (!w.subreddit || post.subreddit.toLowerCase() === w.subreddit.toLowerCase())).length,
      }));
      return send(res, 200, { watches: withMatches });
    }
    if (p === '/api/watches' && req.method === 'POST') {
      const { keyword, subreddit } = await readBody(req);
      if (!keyword || String(keyword).length > 60) return send(res, 400, { error: 'Keyword required' });
      const r = db.prepare('INSERT INTO watches(user_id,keyword,subreddit,created) VALUES(?,?,?,?)')
        .run(user.id, String(keyword), subreddit ? core.cleanSubreddit(subreddit) : '', Date.now());
      return send(res, 201, { id: Number(r.lastInsertRowid) });
    }
    const watchMatch = p.match(/^\/api\/watches\/(\d+)$/);
    if (watchMatch && req.method === 'DELETE') {
      db.prepare('DELETE FROM watches WHERE id=? AND user_id=?').run(Number(watchMatch[1]), user.id);
      return send(res, 200, { deleted: true });
    }
    // ---------- universal web scraper ----------
    if (p === '/api/web/scrape' && req.method === 'POST') {
      const body = await readBody(req);
      const { url: finalUrl, text, contentType } = await web.safeFetch(String(body.url || ''));
      if (!contentType.includes('html') && !text.trim().startsWith('<')) {
        return send(res, 400, { error: 'That URL is not an HTML page (' + contentType + '). Use JSON API mode for APIs.' });
      }
      const root = web.parseHtml(text);
      const result = { url: finalUrl };
      if (Array.isArray(body.fields) && body.fields.length) {
        result.custom = web.extractCustom(root, body.fields, finalUrl);
      }
      if (body.itemSelector && Array.isArray(body.itemFields)) {
        result.items = web.extractRepeated(root, String(body.itemSelector), body.itemFields, finalUrl);
      }
      if (body.auto !== false) result.auto = web.autoExtract(root, text, finalUrl);
      logHistory(user.id, 'web-scrape', finalUrl, result.items ? result.items.length : 1);
      return send(res, 200, result);
    }
    if (p === '/api/web/social' && req.method === 'POST') {
      const { url } = await readBody(req);
      const preview = await web.socialPreview(String(url || ''));
      logHistory(user.id, 'social-preview', String(url).slice(0, 200), 1);
      return send(res, 200, preview);
    }
    if (p === '/api/web/crawl' && req.method === 'POST') {
      const body = await readBody(req);
      const result = await web.crawl(String(body.url || ''), {
        maxPages: Math.min(50, Math.max(1, parseInt(body.maxPages, 10) || 10)),
        sameDomain: body.sameDomain !== false,
      });
      logHistory(user.id, 'crawl', String(body.url).slice(0, 200), result.pages.length);
      return send(res, 200, result);
    }
    if (p === '/api/web/feed' && req.method === 'POST') {
      const { url } = await readBody(req);
      const { text } = await web.safeFetch(String(url || ''));
      const items = web.parseFeed(text);
      logHistory(user.id, 'feed', String(url).slice(0, 200), items.length);
      return send(res, 200, { items, count: items.length });
    }
    if (p === '/api/web/sitemap' && req.method === 'POST') {
      const { url } = await readBody(req);
      const target = /sitemap/i.test(url || '') ? String(url)
        : new URL('/sitemap.xml', String(url || '')).toString();
      const { text } = await web.safeFetch(target);
      const urls = web.parseSitemap(text);
      logHistory(user.id, 'sitemap', target, urls.length);
      return send(res, 200, { urls, count: urls.length });
    }
    if (p === '/api/web/json' && req.method === 'POST') {
      const body = await readBody(req);
      const { text } = await web.safeFetch(String(body.url || ''), { respectRobots: false });
      let data;
      try { data = JSON.parse(text); } catch { return send(res, 400, { error: 'Response is not JSON' }); }
      const result = web.jsonPath(data, String(body.path || ''));
      logHistory(user.id, 'json-api', String(body.url).slice(0, 200), Array.isArray(result) ? result.length : 1);
      return send(res, 200, { result });
    }
    if (p === '/api/scrapers' && req.method === 'GET') {
      return send(res, 200, { scrapers: db.prepare('SELECT * FROM scrapers WHERE user_id=? ORDER BY id DESC').all(user.id) });
    }
    if (p === '/api/scrapers' && req.method === 'POST') {
      const body = await readBody(req);
      if (!body.name || !body.config) return send(res, 400, { error: 'Name and config required' });
      const r = db.prepare('INSERT INTO scrapers(user_id,name,config,created) VALUES(?,?,?,?)')
        .run(user.id, String(body.name).slice(0, 80), JSON.stringify(body.config).slice(0, 20000), Date.now());
      return send(res, 201, { id: Number(r.lastInsertRowid) });
    }
    const scraperMatch = p.match(/^\/api\/scrapers\/(\d+)$/);
    if (scraperMatch && req.method === 'DELETE') {
      db.prepare('DELETE FROM scrapers WHERE id=? AND user_id=?').run(Number(scraperMatch[1]), user.id);
      return send(res, 200, { deleted: true });
    }
    if (p === '/api/history') {
      return send(res, 200, { history: db.prepare('SELECT * FROM history WHERE user_id=? ORDER BY at DESC LIMIT 50').all(user.id) });
    }
    if (p === '/api/stats') {
      const posts = db.prepare('SELECT COUNT(*) n FROM posts WHERE user_id=?').get(user.id).n;
      const cols = db.prepare('SELECT COUNT(*) n FROM collections WHERE user_id=?').get(user.id).n;
      const jobs = db.prepare('SELECT COUNT(*) n FROM jobs WHERE user_id=? AND enabled=1').get(user.id).n;
      return send(res, 200, { savedPosts: posts, collections: cols, activeJobs: jobs });
    }
    return send(res, 404, { error: 'Not found' });
  } catch (e) {
    return send(res, 400, { error: e.message });
  }
});

if (require.main === module) {
  server.listen(PORT, () => console.log(`Reddit Scraper Pro on http://localhost:${PORT}`));
}
module.exports = { server, db };
