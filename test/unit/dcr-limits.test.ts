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
  await assert.rejects(() => service.registerClient({ redirectUris: ['https://app.example.com/cb'], tokenEndpointAuthMethod: 'none' }), (error: unknown) => {
    assert.ok(error instanceof OAuthError);
    assert.equal(error.error, 'invalid_client_metadata');
    assert.equal(error.status, 429);
    return true;
  });

  const roomier = inMemoryStrapi({ clients: clients.slice(0, 499), config: { maxDynamicClients: 500 } });
  const created = await oauthService({ strapi: roomier.strapi }).registerClient({
    redirectUris: ['https://app.example.com/cb'],
    tokenEndpointAuthMethod: 'none',
  });
  assert.ok(created.clientId.startsWith('mcp_client_'));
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
});
