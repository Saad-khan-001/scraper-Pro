'use strict';
const { test, before, after } = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

process.env.DB_PATH = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'rs-')), 'test.db');
process.env.JWT_SECRET = 'test-secret';
const { server } = require('../src/server');
let base, token;

before(async () => {
  await new Promise(r => server.listen(0, r));
  base = `http://127.0.0.1:${server.address().port}`;
});
after(() => server.close());

async function call(method, p, body, auth = true) {
  const r = await fetch(base + p, {
    method,
    headers: { 'Content-Type': 'application/json', ...(auth && token ? { Authorization: 'Bearer ' + token } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  return { status: r.status, json: await r.json().catch(() => ({})) };
}

test('health + auth flow', async () => {
  assert.strictEqual((await call('GET', '/api/health', null, false)).status, 200);
  assert.strictEqual((await call('GET', '/api/stats', null, false)).status, 401);
  const reg = await call('POST', '/api/register', { username: 'tester1', password: 'password123' }, false);
  assert.strictEqual(reg.status, 201);
  token = reg.json.token;
  assert.ok(token);
  const dup = await call('POST', '/api/register', { username: 'tester1', password: 'password123' }, false);
  assert.strictEqual(dup.status, 409);
  const bad = await call('POST', '/api/login', { username: 'tester1', password: 'wrong-pass' }, false);
  assert.strictEqual(bad.status, 401);
  const good = await call('POST', '/api/login', { username: 'tester1', password: 'password123' }, false);
  assert.strictEqual(good.status, 200);
  const weak = await call('POST', '/api/register', { username: 'tester2', password: 'short' }, false);
  assert.strictEqual(weak.status, 400);
});
test('collections, jobs, watches CRUD', async () => {
  const col = await call('POST', '/api/collections', { name: 'Tech watch' });
  assert.strictEqual(col.status, 201);
  const list = await call('GET', '/api/collections');
  assert.strictEqual(list.json.collections.length, 1);
  const job = await call('POST', '/api/jobs', { kind: 'subreddit', intervalMin: 60,
    params: { subreddit: 'technology', collectionId: col.json.id } });
  assert.strictEqual(job.status, 201);
  assert.strictEqual((await call('GET', '/api/jobs')).json.jobs.length, 1);
  const watch = await call('POST', '/api/watches', { keyword: 'AI', subreddit: 'technology' });
  assert.strictEqual(watch.status, 201);
  assert.strictEqual((await call('GET', '/api/watches')).json.watches[0].matches, 0);
  const stats = await call('GET', '/api/stats');
  assert.strictEqual(stats.json.collections, 1);
  assert.strictEqual((await call('DELETE', '/api/jobs/' + job.json.id)).status, 200);
  assert.strictEqual((await call('DELETE', '/api/collections/' + col.json.id)).status, 200);
});
test('input validation rejects bad scrape', async () => {
  const r = await call('POST', '/api/scrape', { kind: 'subreddit', subreddit: '../../etc/passwd' });
  assert.strictEqual(r.status, 400);
  const r2 = await call('POST', '/api/scrape', { kind: 'search', query: '' });
  assert.strictEqual(r2.status, 400);
});
test('security headers present', async () => {
  const r = await fetch(base + '/');
  assert.strictEqual(r.headers.get('x-frame-options'), 'DENY');
  assert.ok(r.headers.get('content-security-policy'));
});
