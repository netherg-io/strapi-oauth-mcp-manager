import assert from 'node:assert/strict';
import { test } from 'node:test';
import pluginConfig from '../../server/src/config';
import oauthController from '../../server/src/controllers/oauth';
import oauthService, { OAuthError } from '../../server/src/services/oauth';
import { inMemoryStrapi } from './helpers/in-memory-strapi';

const hoursAgo = (hours: number) => new Date(Date.now() - hours * 60 * 60 * 1000).toISOString();

const dynamicClient = (id: number, createdAt: string) => ({
  id,
  name: `Dynamic ${id}`,
  clientId: `mcp_client_dyn_${id}`,
  clientSecret: null,
  redirectUris: ['https://app.example.com/cb'],
  tokenEndpointAuthMethod: 'none',
  registrationType: 'dynamic',
  active: true,
  createdAt,
});

test('dynamic client registration is capped (429 invalid_client_metadata when full)', async () => {
  const clients = Array.from({ length: 500 }, (_, index) => dynamicClient(index + 1, hoursAgo(1)));
  const { strapi } = inMemoryStrapi({ clients, config: { maxDynamicClients: 500 } });
  const service = oauthService({ strapi });
  // Full but idle: the oldest grant-less client is evicted to make room, not refused.
  const created = await service.registerClient({
    redirectUris: ['https://app.example.com/cb'],
    tokenEndpointAuthMethod: 'none',
  });
  assert.ok(created.clientId.startsWith('mcp_client_'));

  const roomier = inMemoryStrapi({ clients: clients.slice(0, 499), config: { maxDynamicClients: 500 } });
  const created2 = await oauthService({ strapi: roomier.strapi }).registerClient({
    redirectUris: ['https://app.example.com/cb'],
    tokenEndpointAuthMethod: 'none',
  });
  assert.ok(created2.clientId.startsWith('mcp_client_'));
});

test('a full registry with every client holding a grant still refuses', async () => {
  const clients = Array.from({ length: 2 }, (_, index) => dynamicClient(index + 1, hoursAgo(1)));
  const grants = clients.map((client, index) => ({
    id: index + 1,
    clientId: client.clientId,
    refreshExpiresAt: hoursAgo(-1),
  }));
  const { strapi } = inMemoryStrapi({ clients, grants, config: { maxDynamicClients: 2 } });
  await assert.rejects(
    () => oauthService({ strapi }).registerClient({ redirectUris: ['https://app.example.com/cb'], tokenEndpointAuthMethod: 'none' }),
    (error: unknown) => {
      assert.ok(error instanceof OAuthError);
      assert.equal(error.error, 'invalid_client_metadata');
      assert.equal(error.status, 429);
      return true;
    }
  );
});

test('eviction drops the oldest grant-less client', async () => {
  const clients = [
    { ...dynamicClient(1, hoursAgo(30)), clientId: 'old-idle' },
    { ...dynamicClient(2, hoursAgo(20)), clientId: 'old-busy' },
    { ...dynamicClient(3, hoursAgo(10)), clientId: 'new-idle' },
  ];
  const grants = [{ id: 1, clientId: 'old-busy', refreshExpiresAt: hoursAgo(-1) }];
  const world = inMemoryStrapi({ clients, grants, config: { maxDynamicClients: 3 } });
  await oauthService({ strapi: world.strapi }).registerClient({
    redirectUris: ['https://app.example.com/cb'],
    tokenEndpointAuthMethod: 'none',
  });
  const ids = world.clients.map((row) => row.clientId);
  assert.ok(!ids.includes('old-idle'), `old-idle should be evicted, got ${ids}`);
  assert.ok(ids.includes('old-busy'));
  assert.ok(ids.includes('new-idle'));
  assert.equal(world.clients.length, 3);
});

test('register is rate-limited per IP (20/hour)', async () => {
  const world = inMemoryStrapi({ config: { maxDynamicClients: 500 } });
  const strapi = {
    ...world.strapi,
    plugin: () => ({ service: () => oauthService({ strapi: world.strapi }) }),
  } as any;
  const registerCtx = (ip: string) => ({
    request: { body: { redirect_uris: ['https://app.example.com/cb'] }, headers: {}, ip },
    status: 0,
    body: undefined as any,
    set() {},
  });
  for (let index = 0; index < 20; index++) {
    const ctx: any = registerCtx('10.20.30.40');
    await oauthController({ strapi }).register(ctx);
    assert.equal(ctx.status, 201, `attempt ${index + 1} should succeed`);
  }
  const limited: any = registerCtx('10.20.30.40');
  await oauthController({ strapi }).register(limited);
  assert.equal(limited.status, 429);
  assert.equal(limited.body.error, 'invalid_client_metadata');
  // Another IP is unaffected.
  const other: any = registerCtx('10.20.30.41');
  await oauthController({ strapi }).register(other);
  assert.equal(other.status, 201);
});

test('registration refuses redirect URIs longer than 2048 characters', async () => {
  let serviceCalled = false;
  const strapi = {
    config: {
      get: (key: string) =>
        key === 'plugin::strapi-oauth-mcp-manager' ? { ...pluginConfig.default, dynamicClientRegistration: true } : undefined,
    },
    log: { info() {}, warn() {}, error() {}, debug() {} },
    plugin: () => ({ service: () => ({ registerClient: async () => (serviceCalled = true, { clientId: 'x' }) }) }),
  } as any;
  const ctx = {
    request: { body: { redirect_uris: [`https://app.example.com/${'x'.repeat(2048)}`] }, headers: {} },
    status: 0,
    body: undefined as any,
    set() {},
  };
  await oauthController({ strapi }).register(ctx);
  assert.equal(ctx.status, 400);
  assert.equal(ctx.body.error, 'invalid_redirect_uri');
  assert.equal(serviceCalled, false);
});

test('cleanup deletes never-authorized dynamic clients older than 24 h in one pass', async () => {
  const clients = [
    { ...dynamicClient(1, hoursAgo(25)), clientId: 'stale-unused' },
    { ...dynamicClient(2, hoursAgo(25)), clientId: 'stale-used' },
    { ...dynamicClient(3, hoursAgo(1)), clientId: 'fresh-unused' },
    { ...dynamicClient(4, hoursAgo(25)), clientId: 'stale-manual', registrationType: 'manual' },
  ];
  const grants = [{ id: 1, clientId: 'stale-used', refreshExpiresAt: hoursAgo(-1) }];
  const { strapi, clients: rows } = inMemoryStrapi({ clients, grants });
  const result = await oauthService({ strapi }).cleanupExpired();
  assert.equal(result.clients, 1);
  assert.deepEqual(
    rows.map((row) => row.clientId).sort(),
    ['fresh-unused', 'stale-manual', 'stale-used']
  );
});

test('maxDynamicClients defaults to 500 and must be non-negative', () => {
  assert.equal(pluginConfig.default.maxDynamicClients, 500);
  assert.throws(() => pluginConfig.validator({ maxDynamicClients: -1 }), /maxDynamicClients/);
  assert.throws(() => pluginConfig.validator({ maxDynamicClients: NaN }), /maxDynamicClients/);
  assert.throws(() => pluginConfig.validator({ maxDynamicClients: 1.5 }), /maxDynamicClients/);
  assert.throws(() => pluginConfig.validator({ accessTokenTtl: NaN }), /accessTokenTtl/);
});
