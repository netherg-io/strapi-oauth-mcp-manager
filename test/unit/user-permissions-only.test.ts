import assert from 'node:assert/strict';
import { test } from 'node:test';
import pluginConfig from '../../server/src/config';
import oauthController from '../../server/src/controllers/oauth';

const oauthParams = {
  response_type: 'code',
  client_id: 'mcp_client_u',
  redirect_uri: 'https://app.example.com/cb',
  state: 'state',
  code_challenge: 'challenge',
};
const user = { id: 1, email: 'owner@example.com', isActive: true, blocked: false };

const setup = (mappedToken: any = null) => {
  const minted: any[] = [];
  const service = {
    findClient: async () => ({
      id: 1, name: 'Client', clientId: 'mcp_client_u', redirectUris: ['https://app.example.com/cb'],
      tokenEndpointAuthMethod: 'none', registrationType: 'manual', endUserProvider: 'none', active: true,
    }),
    getMappedToken: async () => mappedToken,
    listSelectableTokens: async () => [{ id: 7, name: 'Locale automation', description: 'Admin API', expiresAt: null }],
    createAuthorizationCode: async (args: any) => (minted.push(args), 'code-u'),
  };
  const strapi = {
    config: {
      get: (key: string) => {
        if (key === 'plugin::strapi-oauth-mcp-manager') return { ...pluginConfig.default, allowUserPermissions: true };
        if (key === 'admin.auth.secret') return 'test-secret';
        return undefined;
      },
    },
    log: { info() {}, warn() {}, error() {}, debug() {} },
    service: (name: string) => (name === 'admin::auth' ? { checkCredentials: async () => [null, user, {}] } : undefined),
    plugin: () => ({ service: () => service }),
    db: { query: () => ({ findOne: async () => user }) },
  } as any;
  return { strapi, minted };
};

const post = (body: Record<string, any>) => ({
  request: { body: { ...oauthParams, step: 'choose', ...body }, headers: {}, ip: '127.0.0.1', origin: 'http://localhost:1337' },
  status: 0, body: undefined as any, type: '', redirected: undefined as string | undefined,
  set() {},
  redirect(url: string) { this.status = 302; this.redirected = url; },
});

// A real ticket from the sign-in step, so the test does not depend on the ticket format.
const signIn = async (strapi: any) => {
  const ctx = post({ step: 'signin', decision: 'continue', email: user.email, password: 'x' });
  await oauthController({ strapi }).authorizeSubmit(ctx);
  assert.equal(ctx.status, 200);
  return { html: String(ctx.body), ticket: String(ctx.body).match(/name="ticket" value="([^"]+)"/)![1] };
};

test('with allowUserPermissions the consent page offers only the role permissions', async () => {
  const { strapi } = setup();
  const { html } = await signIn(strapi);
  assert.match(html, /All of my permissions/);
  assert.match(html, /name="access" value="user"/);
  assert.doesNotMatch(html, /Locale automation|token:7|type="radio"/);
});

test('with allowUserPermissions an unmapped client cannot pick an admin token', async () => {
  const { strapi, minted } = setup();
  const ctx = post({ decision: 'approve', access: 'token:7', ticket: (await signIn(strapi)).ticket });
  await oauthController({ strapi }).authorizeSubmit(ctx);
  assert.equal(ctx.status, 400);
  assert.equal(minted.length, 0);
});

test('with allowUserPermissions the role permissions are granted', async () => {
  const { strapi, minted } = setup();
  const ctx = post({ decision: 'approve', access: 'user', ticket: (await signIn(strapi)).ticket });
  await oauthController({ strapi }).authorizeSubmit(ctx);
  assert.equal(ctx.status, 302);
  assert.equal(minted[0].adminTokenId, null);
});

test('a client mapped to a token still uses that token', async () => {
  const { strapi, minted } = setup({ id: 7, ownerId: 1 });
  const { html, ticket } = await signIn(strapi);
  assert.match(html, /value="token:7"/);
  assert.doesNotMatch(html, /All of my permissions/);
  const ctx = post({ decision: 'approve', access: 'token:7', ticket });
  await oauthController({ strapi }).authorizeSubmit(ctx);
  assert.equal(ctx.status, 302);
  assert.equal(minted[0].adminTokenId, 7);
});
