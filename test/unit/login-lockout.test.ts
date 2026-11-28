import assert from 'node:assert/strict';
import { test } from 'node:test';
import oauthController, { createLoginTracker } from '../../server/src/controllers/oauth';
import { PLUGIN_ID } from '../../server/src/pluginId';

test('a flood of bogus keys never evicts a locked entry', () => {
  const tracker = createLoginTracker();
  for (let attempt = 0; attempt < 5; attempt++) {
    tracker.record('victim@example.com');
  }
  assert.equal(tracker.isLocked('victim@example.com'), true);
  for (let index = 0; index < 10_000; index++) {
    tracker.record(`bogus${index}@example.com`);
  }
  assert.equal(tracker.isLocked('victim@example.com'), true);
});

test('a full tracker fails closed instead of evicting locked entries', () => {
  const tracker = createLoginTracker(15 * 60 * 1000, 5, 3);
  for (const key of ['a', 'b', 'c']) {
    for (let attempt = 0; attempt < 5; attempt++) {
      assert.equal(tracker.record(key), 'ok');
    }
    assert.equal(tracker.isLocked(key), true);
  }
  assert.equal(tracker.record('one-too-many'), 'full');
  for (const key of ['a', 'b', 'c']) {
    assert.equal(tracker.isLocked(key), true);
  }
});

test('expired entries are pruned to make room', () => {
  const tracker = createLoginTracker(-1, 5, 1);
  assert.equal(tracker.record('old'), 'ok');
  assert.equal(tracker.record('new'), 'ok');
  assert.equal(tracker.isLocked('old'), false);
});

const postAuthorize = async (headers: Record<string, string>) => {
  const strapi = {
    config: { get: () => undefined },
    log: { info() {}, warn() {}, error() {}, debug() {} },
    service: () => undefined,
    plugin: (id: string) => {
      assert.equal(id, PLUGIN_ID);
      return { service: () => ({ findClient: async () => null }) };
    },
  } as any;
  const ctx = {
    request: { body: {}, headers, origin: 'http://localhost:1337', ip: '127.0.0.1' },
    status: 0,
    body: undefined as any,
    type: '',
    set() {},
    redirect() {},
  };
  await oauthController({ strapi }).authorizeSubmit(ctx);
  return ctx;
};

test('cross-site POSTs to /authorize are rejected with 403', async () => {
  for (const headers of [{ 'sec-fetch-site': 'cross-site' }, { origin: 'https://evil.example.com' }]) {
    const ctx = await postAuthorize(headers);
    assert.equal(ctx.status, 403, JSON.stringify(headers));
    assert.match(String(ctx.body), /Cross-site/);
  }
});

test('same-origin POSTs still reach validation', async () => {
  const ctx = await postAuthorize({ origin: 'http://localhost:1337' });
  assert.equal(ctx.status, 400);
  assert.match(String(ctx.body), /Unknown or inactive client/);
});
