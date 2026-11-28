import assert from 'node:assert/strict';
import { test } from 'node:test';
import pluginConfig from '../../server/src/config';
import oauthService, { OAuthError } from '../../server/src/services/oauth';
import { hashToken } from '../../server/src/utils/crypto';
import { inMemoryStrapi } from './helpers/in-memory-strapi';

const client = {
  id: 1,
  name: 'Client',
  clientId: 'mcp_client_f',
  redirectUris: [] as string[],
  tokenEndpointAuthMethod: 'client_secret_post',
  registrationType: 'manual',
  adminTokenId: null,
  endUserProvider: 'none',
  active: true,
} as any;

const minutesAgo = (minutes: number) => new Date(Date.now() - minutes * 60 * 1000).toISOString();
const minutesAhead = (minutes: number) => new Date(Date.now() + minutes * 60 * 1000).toISOString();

const setup = (grantOverrides: Record<string, any> = {}, config: Record<string, any> = {}) => {
  const world = inMemoryStrapi({
    config,
    grants: [
      {
        id: 1,
        clientId: client.clientId,
        adminUserId: 1,
        adminTokenId: 7,
        ownsAdminToken: false,
        adminKeyHash: hashToken('key-7'),
        accessTokenHash: hashToken('at-current'),
        refreshTokenHash: hashToken('rt-current'),
        rotatedRefreshTokenHashes: [],
        scope: null,
        resource: null,
        expiresAt: minutesAhead(60),
        refreshExpiresAt: minutesAhead(60 * 24 * 30),
        createdAt: new Date().toISOString(),
        ...grantOverrides,
      },
    ],
    users: [{ id: 1, isActive: true, blocked: false }],
    apiTokens: [{ id: 7, kind: 'admin', name: 'Picked', adminUserOwner: { id: 1 }, accessKey: 'key-7', expiresAt: null }],
  });
  return { service: oauthService({ strapi: world.strapi }), grants: world.grants };
};

test('reusing a twice-rotated token outside the window revokes the grant', async () => {
  const { service, grants } = setup({
    rotatedRefreshTokenHashes: [
      { hash: hashToken('rt-old'), at: minutesAgo(60) },
      { hash: hashToken('rt-newer'), at: minutesAgo(60) },
    ],
    previousRefreshTokenHash: hashToken('rt-newer'),
    rotatedAt: minutesAgo(60),
  });
  await assert.rejects(() => service.refreshGrant(client, 'rt-old'), (error: unknown) => error instanceof OAuthError && error.error === 'invalid_grant');
  assert.equal(grants.length, 0);
});

test('reusing a rotated token inside the window keeps the session', async () => {
  const { service, grants } = setup({
    rotatedRefreshTokenHashes: [{ hash: hashToken('rt-old'), at: new Date().toISOString() }],
    previousRefreshTokenHash: hashToken('rt-old'),
    rotatedAt: new Date().toISOString(),
  });
  await assert.rejects(() => service.refreshGrant(client, 'rt-old'), invalidGrant);
  assert.equal(grants.length, 1);
  const response = await service.refreshGrant(client, 'rt-current');
  assert.ok(response.refresh_token);
});

test('rotation appends to the hash set, and an older entry still revokes', async () => {
  const { service, grants } = setup();
  await service.refreshGrant(client, 'rt-current');
  assert.deepEqual(grants[0].rotatedRefreshTokenHashes, [{ hash: hashToken('rt-current'), at: grants[0].rotatedAt }]);

  const aged = setup({
    refreshTokenHash: hashToken('rt-third'),
    rotatedRefreshTokenHashes: [
      { hash: hashToken('rt-first'), at: minutesAgo(60) },
      { hash: hashToken('rt-second'), at: minutesAgo(60) },
    ],
    previousRefreshTokenHash: hashToken('rt-second'),
    rotatedAt: minutesAgo(60),
  });
  await assert.rejects(() => aged.service.refreshGrant(client, 'rt-first'), invalidGrant);
  assert.equal(aged.grants.length, 0);
});

test('refresh revokes when the admin token key changed or expired', async () => {
  const changed = setup({ adminKeyHash: hashToken('another-key') });
  await assert.rejects(() => changed.service.refreshGrant(client, 'rt-current'), invalidGrant);
  assert.equal(changed.grants.length, 0);

  const expiredWorld = inMemoryStrapi({
    grants: [
      {
        id: 1,
        clientId: client.clientId,
        adminUserId: 1,
        adminTokenId: 7,
        ownsAdminToken: false,
        adminKeyHash: hashToken('key-7'),
        accessTokenHash: hashToken('at-current'),
        refreshTokenHash: hashToken('rt-current'),
        scope: null,
        expiresAt: minutesAhead(60),
        refreshExpiresAt: minutesAhead(60),
        createdAt: new Date().toISOString(),
      },
    ],
    users: [{ id: 1, isActive: true, blocked: false }],
    apiTokens: [{ id: 7, kind: 'admin', name: 'Picked', adminUserOwner: { id: 1 }, accessKey: 'key-7', expiresAt: minutesAgo(1) }],
  });
  const expiredService = oauthService({ strapi: expiredWorld.strapi });
  await assert.rejects(() => expiredService.refreshGrant(client, 'rt-current'), invalidGrant);
  assert.equal(expiredWorld.grants.length, 0);
});

test('grants die at maxSessionTtl', async () => {
  assert.equal(pluginConfig.default.maxSessionTtl, 90 * 24 * 60 * 60);
  assert.throws(() => pluginConfig.validator({ maxSessionTtl: -1 }), /maxSessionTtl/);
  assert.throws(() => pluginConfig.validator({ maxSessionTtl: NaN }), /maxSessionTtl/);
  assert.throws(() => pluginConfig.validator({ maxSessionTtl: 0 }), /maxSessionTtl/);
  assert.throws(() => pluginConfig.validator({ maxSessionTtl: Number.POSITIVE_INFINITY }), /maxSessionTtl/);
  const { service, grants } = setup({ createdAt: minutesAgo(91 * 24 * 60) });
  await assert.rejects(() => service.refreshGrant(client, 'rt-current'), invalidGrant);
  assert.equal(grants.length, 0);
});

test('eleven rotations still remember the first token, so its reuse revokes', async () => {
  const { service, grants } = setup();
  const tokens: string[] = ['rt-current'];
  for (let index = 0; index < 11; index++) {
    const response = await service.refreshGrant(client, tokens[tokens.length - 1]);
    assert.ok(response.refresh_token);
    tokens.push(response.refresh_token as string);
  }
  // All 11 presented hashes are retained (the old slice(-10) kept only 10).
  assert.equal(grants[0].rotatedRefreshTokenHashes.length, 11);
  // Age the first rotation past the reuse window, then reuse it: the session dies.
  grants[0].rotatedRefreshTokenHashes[0].at = minutesAgo(60);
  await assert.rejects(() => service.refreshGrant(client, tokens[0]), invalidGrant);
  assert.equal(grants.length, 0);
});

test('rotating past the cap ends the session', async () => {
  const filler = Array.from({ length: 2500 }, (_, index) => ({ hash: `old-${index}`, at: minutesAgo(60) }));
  const { service, grants } = setup({
    rotatedRefreshTokenHashes: filler,
    previousRefreshTokenHash: 'old-2499',
    rotatedAt: minutesAgo(60),
  });
  await assert.rejects(() => service.refreshGrant(client, 'rt-current'), invalidGrant);
  assert.equal(grants.length, 0);
});

test('resolving with an expired backing admin token kills the grant', async () => {
  const world = inMemoryStrapi({
    grants: [
      {
        id: 1,
        clientId: client.clientId,
        adminUserId: 1,
        adminTokenId: 7,
        ownsAdminToken: false,
        adminKeyHash: hashToken('key-7'),
        accessTokenHash: hashToken('at-current'),
        refreshTokenHash: hashToken('rt-current'),
        scope: null,
        resource: null,
        expiresAt: minutesAhead(60),
        refreshExpiresAt: minutesAhead(60 * 24),
        createdAt: new Date().toISOString(),
      },
    ],
    users: [{ id: 1, isActive: true, blocked: false }],
    apiTokens: [{ id: 7, kind: 'admin', name: 'Picked', adminUserOwner: { id: 1 }, accessKey: 'key-7', expiresAt: minutesAgo(1) }],
  });
  const service = oauthService({ strapi: world.strapi });
  assert.deepEqual(await service.resolveAccessToken('at-current'), { valid: false, reason: 'grant_revoked' });
  assert.equal(world.grants.length, 0);
});

test('cleanup also drops grants past maxSessionTtl', async () => {
  const world = inMemoryStrapi({
    config: { maxSessionTtl: 90 * 24 * 60 * 60 },
    grants: [
      {
        id: 1,
        clientId: client.clientId,
        adminUserId: 1,
        adminTokenId: 7,
        ownsAdminToken: false,
        accessTokenHash: hashToken('at-old'),
        refreshTokenHash: hashToken('rt-old'),
        scope: null,
        expiresAt: minutesAhead(60),
        refreshExpiresAt: minutesAhead(60 * 24 * 30),
        createdAt: minutesAgo(91 * 24 * 60),
      },
      {
        id: 2,
        clientId: client.clientId,
        adminUserId: 1,
        adminTokenId: 7,
        ownsAdminToken: false,
        accessTokenHash: hashToken('at-fresh'),
        refreshTokenHash: hashToken('rt-fresh'),
        scope: null,
        expiresAt: minutesAhead(60),
        refreshExpiresAt: minutesAhead(60 * 24 * 30),
        createdAt: new Date().toISOString(),
      },
    ],
    users: [{ id: 1, isActive: true, blocked: false }],
    apiTokens: [{ id: 7, kind: 'admin', name: 'Picked', adminUserOwner: { id: 1 }, accessKey: 'key-7', expiresAt: null }],
  });
  const service = oauthService({ strapi: world.strapi });
  const result = await service.cleanupExpired();
  assert.equal(result.grants, 1);
  assert.equal(world.grants.length, 1);
  assert.equal(world.grants[0].id, 2);
});

test('code, access-token and refresh-token TTLs must be strictly positive', () => {
  for (const key of ['authorizationCodeTtl', 'accessTokenTtl', 'refreshTokenTtl'] as const) {
    assert.throws(() => pluginConfig.validator({ [key]: 0 }), new RegExp(key));
    assert.throws(() => pluginConfig.validator({ [key]: -1 }), new RegExp(key));
    assert.throws(() => pluginConfig.validator({ [key]: NaN }), new RegExp(key));
    assert.throws(() => pluginConfig.validator({ [key]: Number.POSITIVE_INFINITY }), new RegExp(key));
    assert.doesNotThrow(() => pluginConfig.validator({ [key]: 1 }));
  }
  assert.doesNotThrow(() => pluginConfig.validator({ refreshTokenReuseWindow: 0, cleanupIntervalMs: 0 }));
});

const invalidGrant = (error: unknown) => error instanceof OAuthError && error.error === 'invalid_grant';
