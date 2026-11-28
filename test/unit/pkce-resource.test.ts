import assert from 'node:assert/strict';
import { test } from 'node:test';
import oauthController from '../../server/src/controllers/oauth';
import oauthService, { OAuthError } from '../../server/src/services/oauth';
import { hashToken } from '../../server/src/utils/crypto';
import { inMemoryStrapi } from './helpers/in-memory-strapi';

const confidentialClient = {
  id: 1,
  name: 'Confidential',
  clientId: 'mcp_client_conf',
  redirectUris: ['https://app.example.com/cb'],
  tokenEndpointAuthMethod: 'client_secret_post',
  registrationType: 'manual',
  adminTokenId: null,
  endUserProvider: 'none',
  active: true,
};

const strapiFor = (service: any) =>
  ({
    config: { get: () => undefined },
    log: { info() {}, warn() {}, error() {}, debug() {} },
    plugin: () => ({ service: () => service }),
  }) as any;

const authorizeCtx = (query: Record<string, string>) => {
  const ctx = {
    query,
    request: { origin: 'http://localhost:1337' },
    status: 0,
    body: undefined as any,
    type: '',
    headers: {} as Record<string, string>,
    redirected: undefined as string | undefined,
    set() {},
    redirect(url: string) {
      this.status = 302;
      this.redirected = url;
    },
  };
  return ctx;
};

const serviceWithClient = () => ({ findClient: async () => ({ ...confidentialClient }) });

test('confidential clients must use PKCE on /authorize', async () => {
  const ctx = authorizeCtx({ response_type: 'code', client_id: confidentialClient.clientId, redirect_uri: 'https://app.example.com/cb' });
  await oauthController({ strapi: strapiFor(serviceWithClient()) }).authorize(ctx);
  assert.equal(ctx.status, 302);
  const location = new URL(ctx.redirected!);
  assert.equal(location.searchParams.get('error'), 'invalid_request');
});

test('a non-S256 method is still refused', async () => {
  const ctx = authorizeCtx({
    response_type: 'code',
    client_id: confidentialClient.clientId,
    redirect_uri: 'https://app.example.com/cb',
    code_challenge: 'challenge',
    code_challenge_method: 'plain',
  });
  await oauthController({ strapi: strapiFor(serviceWithClient()) }).authorize(ctx);
  assert.equal(ctx.status, 302);
  assert.equal(new URL(ctx.redirected!).searchParams.get('error'), 'invalid_request');
});

test('a foreign resource on /authorize fails with invalid_target', async () => {
  const ctx = authorizeCtx({
    response_type: 'code',
    client_id: confidentialClient.clientId,
    redirect_uri: 'https://app.example.com/cb',
    code_challenge: 'challenge',
    resource: 'https://evil.example.com/mcp',
  });
  await oauthController({ strapi: strapiFor(serviceWithClient()) }).authorize(ctx);
  assert.equal(ctx.status, 302);
  assert.equal(new URL(ctx.redirected!).searchParams.get('error'), 'invalid_target');
});

test('a non-string resource on /authorize fails instead of being skipped', async () => {
  for (const resource of [['https://evil.example.com/mcp'], { toString: () => 'https://evil.example.com/mcp' }]) {
    const ctx = authorizeCtx({
      response_type: 'code',
      client_id: confidentialClient.clientId,
      redirect_uri: 'https://app.example.com/cb',
      code_challenge: 'challenge',
    } as any);
    (ctx.query as any).resource = resource as any;
    await oauthController({ strapi: strapiFor(serviceWithClient()) }).authorize(ctx);
    assert.equal(ctx.status, 302, JSON.stringify(resource));
    assert.equal(new URL(ctx.redirected!).searchParams.get('error'), 'invalid_target');
  }
  // null counts as omitted, like an absent param: the consent page renders.
  const omitted = authorizeCtx({
    response_type: 'code',
    client_id: confidentialClient.clientId,
    redirect_uri: 'https://app.example.com/cb',
    code_challenge: 'challenge',
  } as any);
  (omitted.query as any).resource = null;
  await oauthController({ strapi: strapiFor(serviceWithClient()) }).authorize(omitted);
  assert.equal(omitted.status, 200);
});

test('the consent page shows the server resource, never the request param', async () => {
  const ctx = authorizeCtx({
    response_type: 'code',
    client_id: confidentialClient.clientId,
    redirect_uri: 'https://app.example.com/cb',
    code_challenge: 'challenge',
    resource: 'http://localhost:1337/mcp',
  });
  await oauthController({ strapi: strapiFor(serviceWithClient()) }).authorize(ctx);
  assert.equal(ctx.status, 200);
  assert.match(String(ctx.body), /http:\/\/localhost:1337\/mcp/);
});

test('a foreign resource on /token fails with invalid_target', async () => {
  let exchanged = false;
  const service = {
    findClient: undefined,
    authenticateClient: async () => ({ ...confidentialClient }),
    exchangeAuthorizationCode: async () => (exchanged = true, {}),
  };
  const ctx = {
    request: { body: { client_id: 'mcp_client_conf', grant_type: 'authorization_code', code: 'x', resource: 'https://evil.example.com/mcp' }, headers: {}, origin: 'http://localhost:1337' },
    status: 0,
    body: undefined as any,
    set() {},
  };
  await oauthController({ strapi: strapiFor(service) }).token(ctx);
  assert.equal(ctx.status, 400);
  assert.equal(ctx.body.error, 'invalid_target');
  assert.equal(exchanged, false);
});

test('a non-string resource on /token fails instead of being skipped', async () => {
  let exchanged = false;
  const service = {
    findClient: undefined,
    authenticateClient: async () => ({ ...confidentialClient }),
    exchangeAuthorizationCode: async () => (exchanged = true, {}),
  };
  for (const resource of [['https://evil.example.com/mcp'], 42]) {
    exchanged = false;
    const ctx = {
      request: { body: { client_id: 'mcp_client_conf', grant_type: 'authorization_code', code: 'x', resource }, headers: {}, origin: 'http://localhost:1337' },
      status: 0,
      body: undefined as any,
      set() {},
    };
    await oauthController({ strapi: strapiFor(service) }).token(ctx);
    assert.equal(ctx.status, 400, JSON.stringify(resource));
    assert.equal(ctx.body.error, 'invalid_target');
    assert.equal(exchanged, false);
  }
});

test('a code without a challenge can no longer be exchanged', async () => {
  const { strapi } = inMemoryStrapi({
    codes: [
      {
        id: 1,
        codeHash: hashToken('code-value'),
        clientId: confidentialClient.clientId,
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
  await assert.rejects(
    () => oauthService({ strapi }).exchangeAuthorizationCode({ ...confidentialClient } as any, { code: 'code-value', redirectUri: 'https://app.example.com/cb' }),
    (error: unknown) => error instanceof OAuthError && error.error === 'invalid_grant'
  );
});
