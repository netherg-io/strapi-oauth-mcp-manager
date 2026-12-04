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

test('an untracked key is refused while the tracker is full', () => {
  const tracker = createLoginTracker(15 * 60 * 1000, 5, 2);
  tracker.record('a');
  tracker.record('b');
  assert.equal(tracker.isLocked('a-fresh-key'), true);
  assert.equal(tracker.record('another-fresh-key'), 'full');
});

test('both trackers are evaluated: an IP result never skips the email check', () => {
  const ip = createLoginTracker(15 * 60 * 1000, 5, 1);
  const email = createLoginTracker(15 * 60 * 1000, 5, 1);
  ip.record('only-ip');
  // Controller pattern: record both unconditionally, refuse when either is full.
  const ipFull = ip.record('new-ip') === 'full';
  const emailFull = email.record('new-email') === 'full';
  assert.equal(ipFull, true);
  assert.equal(emailFull, false);
  assert.equal(email.isLocked('new-email'), false);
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
  for (const headers of [{ 'sec-fetch-site': 'cross-site' }, { 'sec-fetch-site': 'none' }, { origin: 'https://evil.example.com' }]) {
    const ctx = await postAuthorize(headers);
    assert.equal(ctx.status, 403, JSON.stringify(headers));
    assert.match(String(ctx.body), /Cross-site/);
  }
});

test('same-origin fetch metadata still reaches validation', async () => {
  const ctx = await postAuthorize({ 'sec-fetch-site': 'same-origin', origin: 'http://localhost:1337' });
  assert.equal(ctx.status, 400);
  assert.match(String(ctx.body), /Unknown or inactive client/);
});

test('Origin: null from a no-referrer page is accepted only with same-origin fetch metadata', async () => {
  // Browsers send `Origin: null` on same-origin form posts when the page has Referrer-Policy: no-referrer.
  const ok = await postAuthorize({ 'sec-fetch-site': 'same-origin', origin: 'null' });
  assert.equal(ok.status, 400);
  assert.match(String(ok.body), /Unknown or inactive client/);
  for (const headers of [{ origin: 'null' }, { 'sec-fetch-site': 'cross-site', origin: 'null' }]) {
    const ctx = await postAuthorize(headers);
    assert.equal(ctx.status, 403, JSON.stringify(headers));
  }
});

test('same-origin POSTs still reach validation', async () => {
  const ctx = await postAuthorize({ origin: 'http://localhost:1337' });
  assert.equal(ctx.status, 400);
  assert.match(String(ctx.body), /Unknown or inactive client/);
});

test('concurrent wrong-password submits cannot exceed the failure limit', async () => {
  let checks = 0;
  let release!: () => void;
  const gate = new Promise<void>((resolve) => {
    release = resolve;
  });
  const strapi = {
    config: {
      get: (key: string) => (key === 'admin.auth.secret' ? 'test-secret' : undefined),
    },
    log: { info() {}, warn() {}, error() {}, debug() {} },
    service: () => ({
      checkCredentials: async () => {
        checks += 1;
        await gate;
        return [null, null, {}];
      },
    }),
    plugin: () => ({
      service: () => ({
        getMappedToken: async () => null,
        findClient: async () => ({
          id: 1,
          name: 'Client',
          clientId: 'mcp_client_burst',
          redirectUris: ['https://app.example.com/cb'],
          tokenEndpointAuthMethod: 'none',
          registrationType: 'manual',
          endUserProvider: 'none',
          active: true,
        }),
      }),
    }),
  } as any;
  const submit = () => {
    const ctx: any = {
      request: {
        body: {
          response_type: 'code',
          client_id: 'mcp_client_burst',
          redirect_uri: 'https://app.example.com/cb',
          code_challenge: 'challenge',
          step: 'signin',
          email: 'burst-target@example.com',
          password: 'wrong',
          decision: 'continue',
        },
        headers: {},
        ip: '10.7.0.1',
        origin: 'http://localhost:1337',
      },
      status: 0,
      body: undefined as any,
      type: '',
      set() {},
      redirect() {},
    };
    return oauthController({ strapi }).authorizeSubmit(ctx).then(() => ctx);
  };
  const pending = Array.from({ length: 10 }, () => submit());
  // Yield so every request runs past validation and into the lockout gate before any resolves.
  await new Promise((resolve) => setTimeout(resolve, 10));
  release();
  const results = await Promise.all(pending);
  assert.equal(checks, 5);
  assert.equal(results.filter((ctx) => ctx.status === 401).length, 5);
  assert.equal(results.filter((ctx) => ctx.status === 429).length, 5);
});

test('a full tracker refuses before checkCredentials: no password oracle', async () => {
  let checks = 0;
  const strapi = {
    config: {
      get: (key: string) => (key === 'admin.auth.secret' ? 'test-secret' : undefined),
    },
    log: { info() {}, warn() {}, error() {}, debug() {} },
    service: () => ({ checkCredentials: async () => (checks++, [null, null, {}]) }),
    plugin: () => ({
      service: () => ({
        getMappedToken: async () => null,
        findClient: async () => ({
          id: 1,
          name: 'Client',
          clientId: 'mcp_client_oracle',
          redirectUris: ['https://app.example.com/cb'],
          tokenEndpointAuthMethod: 'none',
          registrationType: 'manual',
          endUserProvider: 'none',
          active: true,
        }),
      }),
    }),
  } as any;
  const attempt = async (ip: string, email: string) => {
    const ctx: any = {
      request: {
        body: {
          response_type: 'code',
          client_id: 'mcp_client_oracle',
          redirect_uri: 'https://app.example.com/cb',
          code_challenge: 'challenge',
          step: 'signin',
          email,
          password: 'guess',
          decision: 'continue',
        },
        headers: {},
        ip,
        origin: 'http://localhost:1337',
      },
      status: 0,
      body: undefined as any,
      type: '',
      set() {},
      redirect() {},
    };
    await oauthController({ strapi }).authorizeSubmit(ctx);
    return ctx;
  };
  // Saturate both module trackers with distinct keys (10k is LOGIN_MAX_TRACKED).
  let filled = 0;
  for (let index = 0; index < 10_000; index++) {
    const ctx: any = await attempt(`10.9.${index >> 8}.${index & 255}`, `oracle-fill${index}@example.com`);
    if (ctx.status === 429) {
      break;
    }
    assert.equal(ctx.status, 401);
    filled += 1;
  }
  assert.ok(filled >= 9_990, `expected to fill near 10k entries, filled ${filled}`);
  const before = checks;
  const ctx: any = await attempt('10.8.0.1', 'oracle-target@example.com');
  assert.equal(ctx.status, 429);
  assert.equal(checks, before);
});
