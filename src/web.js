'use strict';
// Universal web scraper engine with SSRF protection.
// - Only http/https, DNS-resolved IPs checked against private ranges
// - Redirects re-validated hop by hop, size + time caps, robots.txt respected
// - Selector engine: tag, .class, #id, tag.class, [attr], descendant chains
// - Extractors: custom fields, article, product, links, meta/OpenGraph,
//   JSON-LD, RSS/Atom, JSON API (path-lite), sitemap
const dns = require('node:dns').promises;
const net = require('node:net');

const UA = 'Mozilla/5.0 (compatible; ScraperPro/1.0; +personal research tool)';
const MAX_BYTES = 3 * 1024 * 1024;

function isPrivateIp(ip) {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split('.').map(Number);
    return a === 10 || a === 127 || a === 0 || (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) || (a === 169 && b === 254) || (a === 100 && b >= 64 && b <= 127) ||
      a >= 224;
  }
  if (net.isIPv6(ip)) {
    const s = ip.toLowerCase();
    return s === '::1' || s.startsWith('fe80') || s.startsWith('fc') || s.startsWith('fd') ||
      s.startsWith('::ffff:127.') || s.startsWith('::ffff:10.') || s.startsWith('::ffff:192.168.');
  }
  return true; // unknown format = block
}

async function assertPublicUrl(raw) {
  let u;
  try { u = new URL(raw); } catch { throw new Error('Invalid URL'); }
  if (!['http:', 'https:'].includes(u.protocol)) throw new Error('Only http/https URLs allowed');
  if (u.username || u.password) throw new Error('URLs with credentials are blocked');
  const host = u.hostname.toLowerCase();
  if (host === 'localhost' || host.endsWith('.local') || host.endsWith('.internal')) {
    throw new Error('Blocked local/internal host');
  }
  if (net.isIP(host)) {
    if (isPrivateIp(host)) throw new Error('Blocked private IP address');
  } else {
    const records = await dns.lookup(host, { all: true }).catch(() => {
      throw new Error('Cannot resolve host: ' + host);
    });
    for (const r of records) {
      if (isPrivateIp(r.address)) throw new Error('Blocked: host resolves to a private IP');
    }
  }
  return u;
}

const robotsCache = new Map();
async function robotsAllows(u, fetchFn) {
  const origin = u.origin;
  if (!robotsCache.has(origin)) {
    let rules = [];
    try {
      const res = await fetchFn(origin + '/robots.txt', {
        headers: { 'User-Agent': UA }, redirect: 'manual',
        signal: AbortSignal.timeout(5000),
      });
      if (res.ok) {
        const text = (await res.text()).slice(0, 200000);
        let applies = false;
        for (const line of text.split('\n')) {
          const [k, ...rest] = line.split(':');
          const key = k.trim().toLowerCase(), val = rest.join(':').trim();
          if (key === 'user-agent') applies = (val === '*');
          else if (applies && key === 'disallow' && val) rules.push(val);
        }
      }
    } catch { /* no robots = allowed */ }
    robotsCache.set(origin, rules);
  }
  const path = u.pathname;
  return !robotsCache.get(origin).some(r => r !== '/' ? path.startsWith(r) : path === '/');
}

async function safeFetch(rawUrl, { fetchFn = fetch, respectRobots = true, accept = 'text/html,application/json,application/xml,text/xml,*/*' } = {}) {
  let url = await assertPublicUrl(rawUrl);
  if (respectRobots && !(await robotsAllows(url, fetchFn))) {
    throw new Error('Blocked by robots.txt — this site does not allow scraping this page');
  }
  for (let hop = 0; hop <= 5; hop++) {
    const res = await fetchFn(url.toString(), {
      headers: { 'User-Agent': UA, Accept: accept },
      redirect: 'manual',
      signal: AbortSignal.timeout(15000),
    });
    if ([301, 302, 303, 307, 308].includes(res.status)) {
      const loc = res.headers.get('location');
      if (!loc) throw new Error('Redirect without location');
      url = await assertPublicUrl(new URL(loc, url).toString());
      continue;
    }
    if (!res.ok) throw new Error(`Fetch failed (${res.status}) for ${url.hostname}`);
    const reader = res.body.getReader();
    const chunks = []; let size = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.length;
      if (size > MAX_BYTES) { reader.cancel(); throw new Error('Page too large (3 MB limit)'); }
      chunks.push(value);
    }
    const text = Buffer.concat(chunks).toString('utf8');
    return { url: url.toString(), status: res.status, contentType: res.headers.get('content-type') || '', text };
  }
  throw new Error('Too many redirects');
}

// ---------- tiny HTML parser ----------
const VOID = new Set(['br', 'img', 'hr', 'input', 'meta', 'link', 'area', 'base', 'col', 'embed', 'source', 'track', 'wbr']);
function parseHtml(html) {
  html = html.replace(/<!--[\s\S]*?-->/g, '')
    .replace(/<script[\s\S]*?<\/script>/gi, m => m) // keep scripts for JSON-LD, handled specially
    .replace(/<style[\s\S]*?<\/style>/gi, '');
  const root = { tag: '#root', attrs: {}, children: [], parent: null };
  let cur = root;
  const re = /<(\/?)([a-zA-Z][a-zA-Z0-9-]*)((?:\s+[^<>]*?)?)(\/?)>|([^<]+)/g;
  let m;
  while ((m = re.exec(html))) {
    if (m[5] !== undefined) {
      if (m[5].trim()) cur.children.push({ tag: '#text', text: decodeEntities(m[5]), parent: cur });
      continue;
    }
    const closing = m[1] === '/', tag = m[2].toLowerCase(), selfClose = m[4] === '/' || VOID.has(tag);
    if (closing) {
      let n = cur;
      while (n && n.tag !== tag) n = n.parent;
      if (n && n.parent) cur = n.parent;
      continue;
    }
    const node = { tag, attrs: parseAttrs(m[3] || ''), children: [], parent: cur };
    cur.children.push(node);
    if (!selfClose) cur = node;
  }
  return root;
}
function parseAttrs(s) {
  const attrs = {};
  const re = /([a-zA-Z_:][-a-zA-Z0-9_:.]*)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'`=<>]+)))?/g;
  let m;
  while ((m = re.exec(s))) attrs[m[1].toLowerCase()] = decodeEntities(m[2] ?? m[3] ?? m[4] ?? '');
  return attrs;
}
function decodeEntities(s) {
  return String(s)
    .replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"').replace(/&#39;|&apos;/g, "'").replace(/&nbsp;/g, ' ')
    .replace(/&#(\d+);/g, (_, n) => String.fromCodePoint(+n))
    .replace(/&#x([0-9a-f]+);/gi, (_, n) => String.fromCodePoint(parseInt(n, 16)));
}
function textOf(node) {
  if (node.tag === '#text') return node.text;
  return node.children.map(textOf).join(' ').replace(/\s+/g, ' ').trim();
}
function matchesSimple(node, sel) {
  if (node.tag === '#text' || node.tag === '#root') return false;
  const m = sel.match(/^([a-zA-Z][a-zA-Z0-9-]*)?((?:[.#][a-zA-Z0-9_-]+)*)((?:\[[^\]]+\])*)$/);
  if (!m) return false;
  if (m[1] && node.tag !== m[1].toLowerCase()) return false;
  for (const part of (m[2].match(/[.#][a-zA-Z0-9_-]+/g) || [])) {
    if (part[0] === '.') {
      if (!(node.attrs.class || '').split(/\s+/).includes(part.slice(1))) return false;
    } else if (node.attrs.id !== part.slice(1)) return false;
  }
  for (const attrSel of (m[3].match(/\[[^\]]+\]/g) || [])) {
    const inner = attrSel.slice(1, -1);
    const [k, v] = inner.split('=').map(x => x && x.trim().replace(/^["']|["']$/g, ''));
    if (!(k.toLowerCase() in node.attrs)) return false;
    if (v !== undefined && node.attrs[k.toLowerCase()] !== v) return false;
  }
  return true;
}
function queryAll(root, selector) {
  const parts = selector.trim().split(/\s+/).filter(Boolean);
  if (!parts.length) return [];
  let current = [root];
  for (const part of parts) {
    const next = [];
    const walk = node => {
      for (const c of node.children || []) {
        if (matchesSimple(c, part)) next.push(c);
        walk(c);
      }
    };
    current.forEach(walk);
    current = next;
    if (!current.length) break;
  }
  return current;
}

// ---------- extractors ----------
function extractMeta(root, baseUrl) {
  const meta = {};
  for (const n of queryAll(root, 'meta')) {
    const key = n.attrs.property || n.attrs.name;
    if (key && n.attrs.content) meta[key.toLowerCase()] = n.attrs.content;
  }
  const titleNode = queryAll(root, 'title')[0];
  const canon = queryAll(root, 'link').find(n => n.attrs.rel === 'canonical');
  return {
    title: meta['og:title'] || (titleNode ? textOf(titleNode) : ''),
    description: meta['og:description'] || meta.description || '',
    image: meta['og:image'] || '',
    siteName: meta['og:site_name'] || '',
    type: meta['og:type'] || '',
    canonical: canon ? canon.attrs.href : baseUrl,
    twitterCard: meta['twitter:card'] || '',
    author: meta.author || '',
    keywords: meta.keywords || '',
  };
}
function extractJsonLd(html) {
  const out = [];
  const re = /<script[^>]+type=["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/gi;
  let m;
  while ((m = re.exec(html))) {
    try { out.push(JSON.parse(m[1].trim())); } catch { /* skip bad json-ld */ }
  }
  return out;
}
function extractLinks(root, baseUrl) {
  const seen = new Set(), links = [];
  for (const n of queryAll(root, 'a')) {
    const href = n.attrs.href;
    if (!href || href.startsWith('#') || href.startsWith('javascript:') || href.startsWith('mailto:')) continue;
    try {
      const abs = new URL(href, baseUrl).toString().split('#')[0];
      if (seen.has(abs)) continue;
      seen.add(abs);
      links.push({ url: abs, text: textOf(n).slice(0, 120), internal: new URL(abs).hostname === new URL(baseUrl).hostname });
    } catch { /* skip */ }
  }
  return links;
}
function extractImages(root, baseUrl) {
  return queryAll(root, 'img').map(n => {
    try { return { src: new URL(n.attrs.src || '', baseUrl).toString(), alt: n.attrs.alt || '' }; }
    catch { return null; }
  }).filter(x => x && x.src.startsWith('http')).slice(0, 100);
}
function extractTables(root) {
  return queryAll(root, 'table').slice(0, 10).map(t => {
    const rows = queryAll(t, 'tr').map(tr =>
      [...queryAll(tr, 'th'), ...queryAll(tr, 'td')].map(c => textOf(c)));
    return rows.filter(r => r.length);
  }).filter(t => t.length);
}
function extractCustom(root, fields, baseUrl) {
  // fields: [{name, selector, attr?, multiple?}]
  const result = {};
  for (const f of fields.slice(0, 30)) {
    const nodes = queryAll(root, String(f.selector || ''));
    const values = nodes.map(n => {
      if (f.attr) {
        const v = n.attrs[String(f.attr).toLowerCase()] || '';
        if ((f.attr === 'href' || f.attr === 'src') && v) {
          try { return new URL(v, baseUrl).toString(); } catch { return v; }
        }
        return v;
      }
      return textOf(n);
    }).filter(v => v !== '');
    result[String(f.name).slice(0, 60)] = f.multiple ? values.slice(0, 100) : (values[0] ?? null);
  }
  return result;
}
function extractRepeated(root, itemSelector, fields, baseUrl) {
  // list scraping: each itemSelector match is one record
  return queryAll(root, itemSelector).slice(0, 200).map(item => {
    const rec = {};
    for (const f of fields.slice(0, 20)) {
      const node = f.selector ? queryAll(item, String(f.selector))[0] : item;
      if (!node) { rec[f.name] = null; continue; }
      if (f.attr) {
        const v = node.attrs[String(f.attr).toLowerCase()] || '';
        rec[f.name] = (f.attr === 'href' || f.attr === 'src') && v
          ? (() => { try { return new URL(v, baseUrl).toString(); } catch { return v; } })() : v;
      } else rec[f.name] = textOf(node);
    }
    return rec;
  });
}
function autoExtract(root, html, baseUrl) {
  const meta = extractMeta(root, baseUrl);
  const headings = ['h1', 'h2', 'h3'].flatMap(h =>
    queryAll(root, h).map(n => ({ level: h, text: textOf(n) })).filter(x => x.text)).slice(0, 50);
  const paragraphs = queryAll(root, 'p').map(textOf).filter(t => t.length > 40).slice(0, 50);
  const prices = [...new Set((textOf(root).match(/(?:Rs\.?|PKR|\$|€|£)\s?[\d,]+(?:\.\d{2})?/g) || []))].slice(0, 20);
  const emails = [...new Set((html.match(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g) || []))].slice(0, 20);
  const phones = [...new Set((textOf(root).match(/(?:\+?\d[\d\s-]{8,}\d)/g) || []).map(s => s.trim()))].slice(0, 20);
  return {
    meta, headings, paragraphs, prices, emails, phones,
    links: extractLinks(root, baseUrl).slice(0, 200),
    images: extractImages(root, baseUrl),
    tables: extractTables(root),
    jsonLd: extractJsonLd(html).slice(0, 5),
    wordCount: textOf(root).split(/\s+/).length,
  };
}

// ---------- feeds / sitemap / json api ----------
function parseFeed(xml) {
  const items = [];
  const blocks = xml.match(/<(item|entry)[\s>][\s\S]*?<\/\1>/gi) || [];
  const pick = (block, tag) => {
    const m = block.match(new RegExp(`<${tag}[^>]*>([\\s\\S]*?)</${tag}>`, 'i'));
    if (!m) return '';
    return decodeEntities(m[1].replace(/<!\[CDATA\[|\]\]>/g, '').replace(/<[^>]+>/g, '')).trim();
  };
  for (const b of blocks.slice(0, 100)) {
    let link = pick(b, 'link');
    if (!link) { const m = b.match(/<link[^>]+href=["']([^"']+)["']/i); link = m ? m[1] : ''; }
    items.push({
      title: pick(b, 'title'), link,
      description: pick(b, 'description') || pick(b, 'summary'),
      date: pick(b, 'pubDate') || pick(b, 'published') || pick(b, 'updated'),
      author: pick(b, 'author') || pick(b, 'dc:creator'),
    });
  }
  return items;
}
function parseSitemap(xml) {
  return [...xml.matchAll(/<loc>([^<]+)<\/loc>/gi)].map(m => decodeEntities(m[1].trim())).slice(0, 1000);
}
function jsonPath(data, path) {
  // path-lite: a.b[0].c or a.b[*].c
  if (!path) return data;
  let cur = [data];
  for (const part of path.split('.')) {
    const m = part.match(/^([a-zA-Z0-9_-]*)((?:\[[^\]]+\])*)$/);
    if (!m) return null;
    const next = [];
    for (const item of cur) {
      let vals = [item];
      if (m[1]) vals = vals.map(v => (v && typeof v === 'object' ? v[m[1]] : undefined));
      for (const idx of (m[2].match(/\[([^\]]+)\]/g) || [])) {
        const key = idx.slice(1, -1);
        const expanded = [];
        for (const v of vals) {
          if (key === '*') { if (Array.isArray(v)) expanded.push(...v); }
          else if (v && typeof v === 'object') expanded.push(v[isNaN(key) ? key : +key]);
        }
        vals = expanded;
      }
      next.push(...vals.filter(v => v !== undefined));
    }
    cur = next;
  }
  return cur.length === 1 ? cur[0] : cur;
}

// ---------- social / discovery ----------
const SOCIAL_PATTERNS = [
  ['youtube', /(?:youtube\.com|youtu\.be)/], ['instagram', /instagram\.com/],
  ['facebook', /facebook\.com/], ['twitter/x', /(?:twitter\.com|x\.com)/],
  ['tiktok', /tiktok\.com/], ['linkedin', /linkedin\.com/],
  ['pinterest', /pinterest\./], ['github', /github\.com/],
  ['reddit', /reddit\.com/], ['telegram', /t\.me/], ['whatsapp', /wa\.me|whatsapp/],
];
function detectSocial(url) {
  for (const [name, re] of SOCIAL_PATTERNS) if (re.test(url)) return name;
  return null;
}
async function socialPreview(url, opts = {}) {
  const platform = detectSocial(url);
  // YouTube oEmbed = official public API, no key needed
  if (platform === 'youtube') {
    const { text } = await safeFetch(
      'https://www.youtube.com/oembed?url=' + encodeURIComponent(url) + '&format=json',
      { ...opts, respectRobots: false });
    const j = JSON.parse(text);
    return { platform, title: j.title, author: j.author_name, authorUrl: j.author_url, thumbnail: j.thumbnail_url, type: j.type };
  }
  const { url: finalUrl, text } = await safeFetch(url, opts);
  const root = parseHtml(text);
  const meta = extractMeta(root, finalUrl);
  return {
    platform: platform || 'website', url: finalUrl, ...meta,
    jsonLd: extractJsonLd(text).slice(0, 3),
    note: platform
      ? 'Public preview data only. Login-walled/private content cannot and should not be scraped.'
      : undefined,
  };
}
async function crawl(startUrl, { maxPages = 10, sameDomain = true, fetchFn } = {}) {
  const start = await assertPublicUrl(startUrl);
  const queue = [start.toString()], seen = new Set(queue), pages = [];
  while (queue.length && pages.length < Math.min(maxPages, 50)) {
    const url = queue.shift();
    try {
      const { url: finalUrl, text, contentType } = await safeFetch(url, { fetchFn });
      if (!contentType.includes('html')) continue;
      const root = parseHtml(text);
      const meta = extractMeta(root, finalUrl);
      const links = extractLinks(root, finalUrl);
      pages.push({ url: finalUrl, title: meta.title, description: meta.description,
        wordCount: textOf(root).split(/\s+/).length, linksFound: links.length });
      for (const l of links) {
        if (seen.has(l.url)) continue;
        if (sameDomain && !l.internal) continue;
        if (/\.(jpg|png|gif|pdf|zip|mp4|css|js)(\?|$)/i.test(l.url)) continue;
        seen.add(l.url); queue.push(l.url);
      }
    } catch (e) {
      pages.push({ url, error: e.message });
    }
  }
  return { pages, discovered: seen.size };
}

module.exports = {
  isPrivateIp, assertPublicUrl, safeFetch, parseHtml, queryAll, textOf,
  extractMeta, extractJsonLd, extractLinks, extractImages, extractTables,
  extractCustom, extractRepeated, autoExtract, parseFeed, parseSitemap,
  jsonPath, detectSocial, socialPreview, crawl, decodeEntities,
};
