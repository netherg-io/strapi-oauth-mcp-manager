import assert from 'node:assert/strict';
import { test } from 'node:test';
import bootstrap from '../../server/src/bootstrap';
import pluginConfig from '../../server/src/config';
import oauthService from '../../server/src/services/oauth';
import { hashToken } from '../../server/src/utils/crypto';
import { inMemoryStrapi } from './helpers/in-memory-strapi';

const client = {
  id: 1,
  name: 'Client',
  clientId: 'mcp_client_j',
  redirectUris: ['https://app.example.com/cb'],
  tokenEndpointAuthMethod: 'client_secret_post',
  registrationType: 'manual',
  adminTokenId: null,
  endUserProvider: 'none',
  active: true,
} as any;

test('deactivation revokes the grant, so reactivation cannot resurrect it', async () => {
  const world = inMemoryStrapi({
    grants: [
      {
        id: 1,
        clientId: client.clientId,
        adminUserId: 1,
        adminTokenId: 7,
        ownsAdminToken: false,
        accessTokenHash: hashToken('at-now'),
        refreshTokenHash: null,
        scope: null,
        resource: null,
        expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
        refreshExpiresAt: new Date(Date.now() + 3_600_000).toISOString(),
        createdAt: new Date().toISOString(),
      },
    ],
    users: [{ id: 1, email: 'owner@example.com', isActive: true, blocked: false }],
    apiTokens: [{ id: 7, kind: 'admin', name: 'Picked', adminUserOwner: { id: 1 }, accessKey: 'key-7', expiresAt: null }],
  });
  const service = oauthService({ strapi: world.strapi });

  world.users[0].blocked = true;
  const denied = await service.resolveAccessToken('at-now');
  assert.equal(denied.valid, false);
  assert.equal(world.grants.length, 0);

  world.users[0].blocked = false;
  assert.deepEqual(await service.resolveAccessToken('at-now'), { valid: false, reason: 'unknown_token' });
});

test('minted admin tokens expire with the grant', async () => {
  const DAY_MS = 24 * 60 * 60 * 1000;
  const verifier = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
  const challenge = 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM';
  const world = inMemoryStrapi({
    // Pin both TTLs so the test means the same with or without maxSessionTtl in defaults.
    config: { allowUserPermissions: true, refreshTokenTtl: 30 * 24 * 60 * 60, maxSessionTtl: 30 * 24 * 60 * 60 },
    codes: [
      {
        id: 1,
        codeHash: hashToken('code-value'),
        clientId: client.clientId,
        adminUserId: 1,
        adminTokenId: null,
        redirectUri: 'https://app.example.com/cb',
        codeChallenge: challenge,
        codeChallengeMethod: 'S256',
        scope: null,
        resource: null,
        expiresAt: new Date(Date.now() + 600_000).toISOString(),
      },
    ],
    users: [{ id: 1, email: 'owner@example.com', isActive: true, blocked: false }],
  });
  let createdWith: any;
  const strapi = {
    ...world.strapi,
    config: {
      get: (key: string) => {
        if (key === 'admin.secrets.encryptionKey') return 'encryption-key';
        return (world.strapi as any).config.get(key);
      },
    },
    service: (name: string) => {
      if (name === 'admin::permission') {
        return { actionProvider: { keys: () => [] }, findUserPermissions: async () => [] };
      }
      if (name === 'admin::api-token-admin') {
        return { ...world.strapi.service(name), create: async (input: any) => ((createdWith = input), { id: 99, accessKey: 'minted-key' }) };
      }
      return (world.strapi as any).service(name);
    },
  } as any;
  await oauthService({ strapi }).exchangeAuthorizationCode(client, { code: 'code-value', redirectUri: 'https://app.example.com/cb', codeVerifier: verifier });
  assert.equal(createdWith.lifespan, 30 * DAY_MS);
});

test('minted tokens use the smallest Strapi lifespan covering the grant', async () => {
  const DAY_MS = 24 * 60 * 60 * 1000;
  const verifier = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
  const challenge = 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM';
  const mintWith = async (configOverride: Record<string, unknown>) => {
    const world = inMemoryStrapi({
      config: { allowUserPermissions: true, refreshTokenTtl: 30 * 24 * 60 * 60, maxSessionTtl: 90 * 24 * 60 * 60, ...configOverride },
      codes: [
        {
          id: 1,
          codeHash: hashToken('code-value'),
          clientId: client.clientId,
          adminUserId: 1,
          adminTokenId: null,
          redirectUri: 'https://app.example.com/cb',
          codeChallenge: challenge,
          codeChallengeMethod: 'S256',
          scope: null,
          resource: null,
          expiresAt: new Date(Date.now() + 600_000).toISOString(),
        },
      ],
      users: [{ id: 1, email: 'owner@example.com', isActive: true, blocked: false }],
    });
    let createdWith: any;
    const strapi = {
      ...world.strapi,
      config: {
        get: (key: string) => {
          if (key === 'admin.secrets.encryptionKey') return 'encryption-key';
          return (world.strapi as any).config.get(key);
        },
      },
      service: (name: string) => {
        if (name === 'admin::permission') {
          return { actionProvider: { keys: () => [] }, findUserPermissions: async () => [] };
        }
        if (name === 'admin::api-token-admin') {
          return { ...world.strapi.service(name), create: async (input: any) => ((createdWith = input), { id: 99, accessKey: 'minted-key' }) };
        }
        return (world.strapi as any).service(name);
      },
    } as any;
    await oauthService({ strapi }).exchangeAuthorizationCode(client, { code: 'code-value', redirectUri: 'https://app.example.com/cb', codeVerifier: verifier });
    return createdWith.lifespan;
  };

  // 1 hour grant: 1h is not an accepted lifespan, so the 7-day preset covers it.
  assert.equal(await mintWith({ refreshTokenTtl: 3600, maxSessionTtl: 3600 }), 7 * DAY_MS);
  // 30-day grant hits the 30-day preset exactly.
  assert.equal(await mintWith({ refreshTokenTtl: 30 * 24 * 60 * 60, maxSessionTtl: 30 * 24 * 60 * 60 }), 30 * DAY_MS);
  // Anything past 90 days caps at the 90-day preset; the exact cap is enforced on refresh/resolve.
  assert.equal(await mintWith({ refreshTokenTtl: 120 * 24 * 60 * 60, maxSessionTtl: 120 * 24 * 60 * 60 }), 90 * DAY_MS);
});

test('deactivate-then-reactivate with no request in between still kills sessions', async () => {
  const world = inMemoryStrapi({
    grants: [
      {
        id: 1,
        clientId: client.clientId,
        adminUserId: 1,
        adminTokenId: 7,
        ownsAdminToken: true,
        accessTokenHash: hashToken('at-now'),
        refreshTokenHash: null,
        scope: null,
        resource: null,
        expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
        refreshExpiresAt: new Date(Date.now() + 3_600_000).toISOString(),
        createdAt: new Date().toISOString(),
      },
    ],
    users: [{ id: 1, email: 'owner@example.com', isActive: true, blocked: false }],
    apiTokens: [{ id: 7, kind: 'admin', name: 'MCP OAuth · Client · owner@example.com · abcd', adminUserOwner: { id: 1 }, accessKey: 'key-7', expiresAt: null }],
  });
  const service = oauthService({ strapi: world.strapi });

  // No resolveAccessToken call here: the lifecycle hook must revoke eagerly.
  await service.revokeUserGrants(1);
  assert.equal(world.grants.length, 0);
  // Reactivation cannot bring the grant back.
  world.users[0].blocked = false;
  assert.deepEqual(await service.resolveAccessToken('at-now'), { valid: false, reason: 'unknown_token' });
});

test('blocking a user revokes grants through the lifecycle hook', async () => {
  const world = inMemoryStrapi({
    grants: [
      {
        id: 1,
        clientId: client.clientId,
        adminUserId: 1,
        adminTokenId: 7,
        ownsAdminToken: false,
        accessTokenHash: hashToken('at-now'),
        refreshTokenHash: null,
        scope: null,
        resource: null,
        expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
        refreshExpiresAt: new Date(Date.now() + 3_600_000).toISOString(),
        createdAt: new Date().toISOString(),
      },
    ],
    users: [{ id: 1, email: 'owner@example.com', isActive: true, blocked: false }],
    apiTokens: [{ id: 7, kind: 'admin', name: 'Picked', adminUserOwner: { id: 1 }, accessKey: 'key-7', expiresAt: null }],
  });
  const subscriptions: any[] = [];
  const service = oauthService({ strapi: world.strapi });
  const strapi = {
    ai: { mcp: { isEnabled: () => true } },
    config: { get: (key: string) => (key === 'plugin::strapi-oauth-mcp-manager' ? { ...pluginConfig.default, cleanupIntervalMs: 0 } : 'k') },
    log: { info() {}, warn() {}, error() {}, debug() {} },
    server: { use() {}, routes() {} },
    plugin: () => ({ controller: () => ({}), service: () => service }),
    db: { lifecycles: { subscribe: (sub: any) => subscriptions.push(sub) }, query: (world.strapi as any).db.query },
  } as any;
  await bootstrap({ strapi });
  const userHook = subscriptions.find((sub) => (sub.models ?? []).includes('admin::user'));
  assert.ok(userHook, 'bootstrap subscribes to admin::user');
  // Block: grants die with no resolve call. Unblock: nothing comes back.
  await userHook.afterUpdate({ result: { id: 1, isActive: true, blocked: true } });
  assert.equal(world.grants.length, 0);
  await userHook.afterUpdate({ result: { id: 1, isActive: true, blocked: false } });
  assert.equal(world.grants.length, 0);
  // Active updates do not revoke.
  world.grants.push({
    id: 2,
    clientId: client.clientId,
    adminUserId: 1,
    adminTokenId: 7,
    ownsAdminToken: false,
    accessTokenHash: hashToken('at-other'),
    refreshTokenHash: null,
    scope: null,
    resource: null,
    expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
    refreshExpiresAt: new Date(Date.now() + 3_600_000).toISOString(),
    createdAt: new Date().toISOString(),
  });
  await userHook.afterUpdate({ result: { id: 1, isActive: true, blocked: false } });
  assert.equal(world.grants.length, 1);
});

test('validator rejects maxSessionTtl above 90 days when allowUserPermissions is enabled', () => {
  const ninetyDays = 90 * 24 * 60 * 60;
  assert.throws(
    () => pluginConfig.validator({ allowUserPermissions: true, maxSessionTtl: ninetyDays + 1 } as any),
    /maxSessionTtl.*90/i
  );
  assert.doesNotThrow(() => pluginConfig.validator({ allowUserPermissions: true, maxSessionTtl: ninetyDays } as any));
  assert.doesNotThrow(() => pluginConfig.validator({ allowUserPermissions: false, maxSessionTtl: ninetyDays + 1 } as any));
});

test('failed lifecycle revoke followed by reactivation still refuses old access and refresh tokens', async () => {
  const oldCreatedAt = new Date(Date.now() - 60_000).toISOString();
  const makeWorld = () =>
    inMemoryStrapi({
      grants: [
        {
          id: 1,
          clientId: client.clientId,
          adminUserId: 1,
          adminTokenId: 7,
          ownsAdminToken: false,
          accessTokenHash: hashToken('at-before-fail'),
          refreshTokenHash: hashToken('rt-before-fail'),
          scope: null,
          resource: null,
          expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
          refreshExpiresAt: new Date(Date.now() + 3_600_000).toISOString(),
          createdAt: oldCreatedAt,
        },
        {
          id: 2,
          clientId: client.clientId,
          adminUserId: 1,
          adminTokenId: 7,
          ownsAdminToken: false,
          accessTokenHash: hashToken('at-before-fail-2'),
          refreshTokenHash: hashToken('rt-before-fail-2'),
          scope: null,
          resource: null,
          expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
          refreshExpiresAt: new Date(Date.now() + 3_600_000).toISOString(),
          createdAt: oldCreatedAt,
        },
      ],
      users: [{ id: 1, email: 'owner@example.com', isActive: true, blocked: false }],
      apiTokens: [{ id: 7, kind: 'admin', name: 'Picked', adminUserOwner: { id: 1 }, accessKey: 'key-7', expiresAt: null }],
    });

  const world = makeWorld();
  const storeData = new Map<string, unknown>();
  world.strapi.store = () => ({
    get: async ({ key }: { key: string }) => storeData.get(key),
    set: async ({ key, value }: { key: string; value: unknown }) => {
      storeData.set(key, value);
    },
    delete: async ({ key }: { key: string }) => {
      storeData.delete(key);
    },
  });

  const subscriptions: any[] = [];
  const service = oauthService({ strapi: world.strapi });
  const failingService = {
    ...service,
    revokeUserGrants: async () => {
      throw new Error('transient db error');
    },
  };
  const strapi = {
    ai: { mcp: { isEnabled: () => true } },
    config: { get: (key: string) => (key === 'plugin::strapi-oauth-mcp-manager' ? { ...pluginConfig.default, cleanupIntervalMs: 0 } : 'k') },
    log: { info() {}, warn() {}, error() {}, debug() {} },
    server: { use() {}, routes() {} },
    plugin: () => ({ controller: () => ({}), service: () => failingService }),
    db: { lifecycles: { subscribe: (sub: any) => subscriptions.push(sub) }, query: (world.strapi as any).db.query },
    store: world.strapi.store,
  } as any;

  await bootstrap({ strapi });
  const userHook = subscriptions.find((sub) => (sub.models ?? []).includes('admin::user'));
  assert.ok(userHook);

  // Deactivate: revokeUserGrants throws, so both grants remain in DB.
  world.users[0].isActive = false;
  await userHook.afterUpdate({ result: { id: 1, isActive: false, blocked: false } });
  assert.equal(world.grants.length, 2);

  // Reactivate: user is active again, and a fresh service instance simulates a restart.
  world.users[0].isActive = true;
  await userHook.afterUpdate({ result: { id: 1, isActive: true, blocked: false } });
  const freshService = oauthService({ strapi: world.strapi });

  // Old access token must be refused and its grant deleted.
  const resolved = await freshService.resolveAccessToken('at-before-fail');
  assert.equal(resolved.valid, false);
  assert.equal(world.grants.some((g) => g.id === 1), false);

  // Old refresh token must be refused and its grant deleted.
  await assert.rejects(() => freshService.refreshGrant(client, 'rt-before-fail-2'), /revoked/i);
  assert.equal(world.grants.some((g) => g.id === 2), false);

  // A new grant created after reactivation still works.
  world.grants.push({
    id: 3,
    clientId: client.clientId,
    adminUserId: 1,
    adminTokenId: 7,
    ownsAdminToken: false,
    accessTokenHash: hashToken('at-after-reactivate'),
    refreshTokenHash: hashToken('rt-after-reactivate'),
    scope: null,
    resource: null,
    expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
    refreshExpiresAt: new Date(Date.now() + 3_600_000).toISOString(),
    createdAt: new Date(Date.now() + 1_000).toISOString(),
  });
  const after = await freshService.resolveAccessToken('at-after-reactivate');
  assert.equal(after.valid, true);
});
