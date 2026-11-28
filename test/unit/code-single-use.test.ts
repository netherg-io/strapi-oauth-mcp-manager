import assert from 'node:assert/strict';
import { test } from 'node:test';
import oauthService, { OAuthError } from '../../server/src/services/oauth';
import { hashToken } from '../../server/src/utils/crypto';
import { inMemoryStrapi } from './helpers/in-memory-strapi';

const client = {
  id: 1,
  name: 'Test client',
  clientId: 'mcp_client_x',
  clientSecret: 'secret',
  redirectUris: ['https://app.example.com/cb'],
  tokenEndpointAuthMethod: 'client_secret_post',
  registrationType: 'manual',
  adminTokenId: null,
  endUserProvider: 'none',
  active: true,
} as const;

const worldWithCode = () => {
  const world = inMemoryStrapi({
    codes: [
      {
        id: 1,
        codeHash: hashToken('code-value'),
        clientId: client.clientId,
        adminUserId: 1,
        adminTokenId: 7,
        redirectUri: 'https://app.example.com/cb',
        codeChallenge: null,
        codeChallengeMethod: null,
        scope: null,
        resource: null,
        expiresAt: new Date(Date.now() + 600_000).toISOString(),
      },
    ],
    users: [{ id: 1, isActive: true, blocked: false }],
    apiTokens: [{ id: 7, kind: 'admin', name: 'Picked', adminUserOwner: { id: 1 }, accessKey: 'key-7', expiresAt: null }],
  });
  return { service: oauthService({ strapi: world.strapi }), grants: world.grants };
};

const exchange = (service: ReturnType<typeof oauthService>) =>
  service.exchangeAuthorizationCode({ ...client } as any, { code: 'code-value', redirectUri: 'https://app.example.com/cb' });

test('two concurrent requests spend one code only once', async () => {
  const { service, grants } = worldWithCode();
  const [first, second] = await Promise.allSettled([exchange(service), exchange(service)]);
  const fulfilled = [first, second].filter((result) => result.status === 'fulfilled');
  const rejected = [first, second].filter((result) => result.status === 'rejected');
  assert.equal(fulfilled.length, 1);
  assert.equal(rejected.length, 1);
  assert.equal((rejected[0] as PromiseRejectedResult).reason instanceof OAuthError, true);
  assert.equal(((rejected[0] as PromiseRejectedResult).reason as OAuthError).error, 'invalid_grant');
  assert.equal(grants.length, 1);
});

test('a spent code cannot be replayed', async () => {
  const { service } = worldWithCode();
  await exchange(service);
  await assert.rejects(() => exchange(service), (error: unknown) => error instanceof OAuthError && error.error === 'invalid_grant');
});
