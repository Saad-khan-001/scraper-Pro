'use strict';
const { test } = require('node:test');
const assert = require('node:assert');
const core = require('../src/core');
const { assertRedditUrl } = require('../src/reddit');

test('validation', () => {
  assert.ok(core.validSubreddit('technology'));
  assert.ok(core.validSubreddit('r/technology'));
  assert.ok(!core.validSubreddit('bad name!'));
  assert.ok(!core.validSubreddit('../etc'));
  assert.ok(core.validUsername('some-user_1'));
  assert.ok(!core.validUsername('x'));
  assert.strictEqual(core.clampLimit(9999), 100);
  assert.strictEqual(core.clampLimit('abc'), 25);
  assert.strictEqual(core.clampLimit(0), 1);
});
test('password hashing', () => {
  const h = core.hashPassword('secret123');
  assert.ok(core.verifyPassword('secret123', h));
  assert.ok(!core.verifyPassword('wrong', h));
  assert.ok(!h.includes('secret123'));
});
test('tokens', () => {
  const t = core.signToken({ sub: 1, username: 'a' }, 's3cret');
  assert.strictEqual(core.verifyToken(t, 's3cret').username, 'a');
  assert.strictEqual(core.verifyToken(t, 'wrong'), null);
  assert.strictEqual(core.verifyToken(t + 'x', 's3cret'), null);
  assert.strictEqual(core.verifyToken('garbage', 's3cret'), null);
  const expired = core.signToken({ sub: 1 }, 's3cret', -10);
  assert.strictEqual(core.verifyToken(expired, 's3cret'), null);
});
test('parse listing + comments', () => {
  const listing = { data: { children: [
    { kind: 't3', data: { id: 'abc', subreddit: 'tech', title: 'Great new tool', author: 'bob',
      score: 120, num_comments: 30, created_utc: 1700000000, permalink: '/r/tech/comments/abc/x/',
      selftext: 'love it', domain: 'self.tech', upvote_ratio: 0.95 } },
    { kind: 't1', data: { id: 'zz' } },
  ] } };
  const posts = core.parseListing(listing);
  assert.strictEqual(posts.length, 1);
  assert.strictEqual(posts[0].permalink, 'https://www.reddit.com/r/tech/comments/abc/x/');
  const comments = core.parseComments([{}, { data: { children: [
    { kind: 't1', data: { id: 'c1', author: 'amy', body: 'nice', score: 5,
      replies: { data: { children: [{ kind: 't1', data: { id: 'c2', author: 'ben', body: 'agreed', score: 2 } }] } } } },
  ] } }]);
  assert.strictEqual(comments.length, 2);
});
test('analytics', () => {
  const posts = [
    { id: '1', subreddit: 'a', title: 'Great amazing tool launch', author: 'bob', score: 100, comments: 10, createdUtc: 1700000000, selftext: 'love', domain: 'x.com', nsfw: false },
    { id: '2', subreddit: 'a', title: 'Terrible broken update', author: 'bob', score: 10, comments: 2, createdUtc: 1700003600, selftext: 'hate', domain: 'x.com', nsfw: true },
  ];
  const a = core.analyze(posts);
  assert.strictEqual(a.count, 2);
  assert.strictEqual(a.avgScore, 55);
  assert.strictEqual(a.topAuthors[0].name, 'bob');
  assert.strictEqual(a.sentiment.positive, 1);
  assert.strictEqual(a.sentiment.negative, 1);
  assert.strictEqual(a.nsfw, 1);
  assert.strictEqual(core.analyze([]).count, 0);
});
test('csv export escapes', () => {
  const csv = core.postsToCsv([{ id: '1', subreddit: 'a', title: 'He said "hi", ok', author: 'b', score: 1, comments: 0 }]);
  assert.ok(csv.includes('"He said ""hi"", ok"'));
});
test('rate limiter + cache', () => {
  const rl = new core.RateLimiter(2, 60000);
  assert.ok(rl.allow('k')); assert.ok(rl.allow('k')); assert.ok(!rl.allow('k'));
  assert.ok(rl.allow('other'));
  const c = new core.TtlCache(50);
  c.set('a', 1); assert.strictEqual(c.get('a'), 1);
});
test('ssrf guard', () => {
  assert.ok(assertRedditUrl('https://www.reddit.com/r/tech/hot.json'));
  assert.throws(() => assertRedditUrl('https://evil.com/steal'));
  assert.throws(() => assertRedditUrl('http://www.reddit.com/x'));
  assert.throws(() => assertRedditUrl('https://169.254.169.254/latest/meta-data'));
});
