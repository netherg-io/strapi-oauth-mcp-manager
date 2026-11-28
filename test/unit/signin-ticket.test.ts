import assert from 'node:assert/strict';
import { test } from 'node:test';
import pluginConfig from '../../server/src/config';
import oauthController from '../../server/src/controllers/oauth';
import { signConsentTicket, verifyConsentTicket, consumeConsentTicket } from '../../server/src/utils/crypto';

const bindingFor = (scope = '', resource = '') =>
  `consent-ticket:v1:${JSON.stringify(['mcp_client_h', 'https://app.example.com/cb', 'challenge', 'state', scope, resource])}`;

test('consent tickets are single-use', () => {
  const binding = bindingFor();
  const ticket = signConsentTicket('secret', 7, binding);
  assert.equal(verifyConsentTicket('secret', ticket, binding), 7);
  assert.equal(consumeConsentTicket(ticket), true);
  assert.equal(consumeConsentTicket(ticket), false);
});

test('two sign-ins for the same request get independent tickets', () => {
  const binding = bindingFor();
  const first = signConsentTicket('secret', 7, binding);
  const second = signConsentTicket('secret', 7, binding);
  assert.notEqual(first, second);
  assert.equal(verifyConsentTicket('secret', first, binding), 7);
  assert.equal(verifyConsentTicket('secret', second, binding), 7);
  assert.equal(consumeConsentTicket(first), true);
  assert.equal(consumeConsentTicket(second), true);
});

test('consent tickets reject extra segments and rebound requests', () => {
  const binding = bindingFor('scope', 'http://localhost:1337/mcp');
  const ticket = signConsentTicket('secret', 7, binding);
  assert.equal(verifyConsentTicket('secret', `${ticket}.extra`, binding), null);
  const rebound = binding.replace('scope', 'other-scope');
  assert.equal(verifyConsentTicket('secret', signConsentTicket('secret', 7, rebound), binding), null);
  assert.equal(verifyConsentTicket('secret', ticket, binding), 7);
});

const clientRow = {
  id: 1,
  name: 'Client',
  clientId: 'mcp_client_h',
  redirectUris: ['https://app.example.com/cb'],
  tokenEndpointAuthMethod: 'none',
  registrationType: 'manual',
  endUserProvider: 'none',
  active: true,
};

const oauthParams = {
  response_type: 'code',
  client_id: 'mcp_client_h',
  redirect_uri: 'https://app.example.com/cb',
  state: 'state',
  code_challenge: 'challenge',
};

const strapiFor = (options: { user: any; tokens?: any[] }) => {
  const service = {
    findClient: async () => ({ ...clientRow }),
    getMappedToken: async () => null,
    listSelectableTokens: async () => options.tokens ?? [],
  };
  return {
    config: {
      get: (key: string) => {
        if (key === 'plugin::strapi-oauth-mcp-manager') return { ...pluginConfig.default };
        if (key === 'admin.auth.secret') return 'test-secret';
        return undefined;
      },
    },
    log: { info() {}, warn() {}, error() {}, debug() {} },
    service: (name: string) =>
      name === 'admin::auth' ? { checkCredentials: async () => [null, options.user, {}] } : undefined,
    plugin: () => ({ service: () => service }),
    db: {
      query: (uid: string) => {
        assert.equal(uid, 'admin::user');
        return { findOne: async () => options.user };
      },
    },
  } as any;
};

const postCtx = (body: Record<string, any>) => {
  const ctx = {
    request: { body, headers: {}, ip: '127.0.0.1', origin: 'http://localhost:1337' },
    status: 0,
    body: undefined as any,
    type: '',
    redirected: undefined as string | undefined,
    set() {},
    redirect(url: string) {
      this.status = 302;
      this.redirected = url;
    },
  };
  return ctx;
};

test('a blocked admin is refused at the sign-in step', async () => {
  const strapi = strapiFor({ user: { id: 1, email: 'blocked@example.com', isActive: true, blocked: true } });
  const ctx = postCtx({ ...oauthParams, step: 'signin', email: 'blocked@example.com', password: 'x', decision: 'continue' });
  await oauthController({ strapi }).authorizeSubmit(ctx);
  assert.equal(ctx.status, 403);
  assert.match(String(ctx.body), /not active/);
});

test('an inactive admin is refused at the sign-in step', async () => {
  const strapi = strapiFor({ user: { id: 1, email: 'gone@example.com', isActive: false, blocked: false } });
  const ctx = postCtx({ ...oauthParams, step: 'signin', email: 'gone@example.com', password: 'x', decision: 'continue' });
  await oauthController({ strapi }).authorizeSubmit(ctx);
  assert.equal(ctx.status, 403);
});

test('refreshing the token list keeps the same ticket valid', async () => {
  const binding = bindingFor();
  const ticket = signConsentTicket('test-secret', 1, binding);
  const strapi = strapiFor({ user: { id: 1, email: 'owner@example.com', isActive: true, blocked: false } });
  const ctx = postCtx({ ...oauthParams, step: 'choose', decision: 'refresh', ticket });
  await oauthController({ strapi }).authorizeSubmit(ctx);
  assert.equal(ctx.status, 200);
  const renewed = String(ctx.body).match(/name="ticket" value="([^"]+)"/)?.[1];
  assert.equal(renewed, ticket);
  assert.equal(verifyConsentTicket('test-secret', renewed, binding), 1);
});

test('two approves with one ticket mint a single code', async () => {
  const binding = bindingFor();
  const ticket = signConsentTicket('test-secret', 1, binding);
  const created: string[] = [];
  const base = strapiFor({ user: { id: 1, email: 'owner@example.com', isActive: true, blocked: false }, tokens: [{ id: 7 }] });
  const service = base.plugin().service();
  service.createAuthorizationCode = async () => (created.push('code'), 'code-xyz');
  const strapi = { ...base, plugin: () => ({ service: () => service }) };
  const approve = () => postCtx({ ...oauthParams, step: 'choose', decision: 'approve', ticket, access: 'token:7' });
  const first = approve();
  await oauthController({ strapi }).authorizeSubmit(first);
  assert.equal(first.status, 302);
  assert.match(String(first.redirected), /code=code-xyz/);
  const second = approve();
  await oauthController({ strapi }).authorizeSubmit(second);
  assert.equal(second.status, 401);
  assert.equal(created.length, 1);
});
