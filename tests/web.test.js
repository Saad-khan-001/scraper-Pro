'use strict';
const { test } = require('node:test');
const assert = require('node:assert');
const web = require('../src/web');

const HTML = `<html><head><title>Shop</title>
<meta property="og:title" content="Best Shoes">
<meta property="og:image" content="https://cdn.example.com/a.jpg">
<script type="application/ld+json">{"@type":"Product","name":"Shoe","offers":{"price":"4999"}}</script>
</head><body>
<h1 class="main">Best Shoes &amp; More</h1>
<div class="card"><h2>Runner X</h2><span class="price">Rs 4,999</span><a href="/p/1">Buy</a></div>
<div class="card"><h2>Runner Y</h2><span class="price">Rs 6,499</span><a href="/p/2">Buy</a></div>
<p>Contact us at help@shop.example.com for a great deal today please.</p>
<table><tr><th>Size</th><th>Stock</th></tr><tr><td>42</td><td>10</td></tr></table>
<img src="/img/a.jpg" alt="shoe">
</body></html>`;

test('selector engine', () => {
  const root = web.parseHtml(HTML);
  assert.strictEqual(web.textOf(web.queryAll(root, 'h1.main')[0]), 'Best Shoes & More');
  assert.strictEqual(web.queryAll(root, 'div.card').length, 2);
  assert.strictEqual(web.queryAll(root, 'div.card h2').length, 2);
  assert.strictEqual(web.queryAll(root, '[href="/p/1"]').length, 1);
});
test('custom + repeated extraction', () => {
  const root = web.parseHtml(HTML);
  const custom = web.extractCustom(root, [
    { name: 'title', selector: 'h1' },
    { name: 'prices', selector: '.price', multiple: true },
  ], 'https://shop.example.com/');
  assert.strictEqual(custom.title, 'Best Shoes & More');
  assert.deepStrictEqual(custom.prices, ['Rs 4,999', 'Rs 6,499']);
  const items = web.extractRepeated(root, '.card', [
    { name: 'name', selector: 'h2' },
    { name: 'price', selector: '.price' },
    { name: 'link', selector: 'a', attr: 'href' },
  ], 'https://shop.example.com/');
  assert.strictEqual(items.length, 2);
  assert.strictEqual(items[0].link, 'https://shop.example.com/p/1');
});
test('auto extract: meta, json-ld, emails, tables, prices', () => {
  const root = web.parseHtml(HTML);
  const a = web.autoExtract(root, HTML, 'https://shop.example.com/');
  assert.strictEqual(a.meta.title, 'Best Shoes');
  assert.strictEqual(a.jsonLd[0]['@type'], 'Product');
  assert.ok(a.emails.includes('help@shop.example.com'));
  assert.strictEqual(a.tables[0][1][0], '42');
  assert.ok(a.prices.some(p => p.includes('4,999')));
  assert.strictEqual(a.images[0].src, 'https://shop.example.com/img/a.jpg');
});
test('feed + sitemap + json path', () => {
  const feed = `<rss><channel><item><title>Post 1</title><link>https://x.com/1</link>
    <description><![CDATA[Hello <b>world</b>]]></description><pubDate>Mon, 01 Dec 2026</pubDate></item></channel></rss>`;
  const items = web.parseFeed(feed);
  assert.strictEqual(items[0].title, 'Post 1');
  assert.strictEqual(items[0].description, 'Hello world');
  assert.deepStrictEqual(web.parseSitemap('<urlset><url><loc>https://x.com/a</loc></url></urlset>'), ['https://x.com/a']);
  const data = { data: { items: [{ title: 'a' }, { title: 'b' }] } };
  assert.deepStrictEqual(web.jsonPath(data, 'data.items[*].title'), ['a', 'b']);
  assert.strictEqual(web.jsonPath(data, 'data.items[1].title'), 'b');
});
test('ssrf protection', async () => {
  assert.ok(web.isPrivateIp('127.0.0.1'));
  assert.ok(web.isPrivateIp('192.168.1.1'));
  assert.ok(web.isPrivateIp('169.254.169.254'));
  assert.ok(web.isPrivateIp('::1'));
  assert.ok(!web.isPrivateIp('8.8.8.8'));
  await assert.rejects(() => web.assertPublicUrl('http://127.0.0.1/admin'), /private/);
  await assert.rejects(() => web.assertPublicUrl('http://localhost:4173/'), /local/);
  await assert.rejects(() => web.assertPublicUrl('file:///etc/passwd'), /http/);
  await assert.rejects(() => web.assertPublicUrl('https://user:pass@example.com/'), /credentials/);
});
test('social detection', () => {
  assert.strictEqual(web.detectSocial('https://www.youtube.com/watch?v=abc'), 'youtube');
  assert.strictEqual(web.detectSocial('https://www.instagram.com/p/xyz'), 'instagram');
  assert.strictEqual(web.detectSocial('https://example.com'), null);
});
