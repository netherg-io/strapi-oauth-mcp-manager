import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test } from 'node:test';
import pluginConfig from '../../server/src/config';
import oauthService from '../../server/src/services/oauth';
import { hashToken } from '../../server/src/utils/crypto';
import { inMemoryStrapi } from './helpers/in-memory-strapi';

// A fixed PKCE pair (S256): every code is issued for a challenge now.
const codeVerifier = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';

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
  const world = inMemoryStrapi({
    config: { allowUserPermissions: true },
    codes: [
      {
        id: 1,
        codeHash: hashToken('code-value'),
        clientId: client.clientId,
        adminUserId: 1,
        adminTokenId: null,
        redirectUri: 'https://app.example.com/cb',
        codeChallenge: createHash('sha256').update(codeVerifier).digest('base64url'),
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
  await oauthService({ strapi }).exchangeAuthorizationCode(
    client,
    { code: 'code-value', redirectUri: 'https://app.example.com/cb', codeVerifier }
  );
  assert.equal(createdWith.lifespan, pluginConfig.default.refreshTokenTtl * 1000);
});
