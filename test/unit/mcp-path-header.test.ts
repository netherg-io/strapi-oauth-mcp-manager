import assert from 'node:assert/strict';
import { test } from 'node:test';
import mcpOauthMiddleware from '../../server/src/middlewares/mcp-oauth';

const strapiFor = (resolveAccessToken: (token: string) => Promise<any>, seen: string[] = []) =>
  ({
    log: { info() {}, warn() {}, error() {}, debug() {} },
    plugin: () => ({
      service: () => ({
        resolveAccessToken: async (token: string) => (seen.push(token), resolveAccessToken(token)),
      }),
    }),
    config: { get: () => undefined },
  }) as any;

const ctxFor = (path: string, method = 'POST', authorization = 'Bearer mcp_at_test') => ({
  path,
  method,
  request: { headers: { authorization }, origin: 'http://localhost:1337' },
  status: 0,
  body: undefined as any,
  set() {},
});

test('trailing slashes and case do not bypass the gate', async () => {
  for (const path of ['/mcp/', '/MCP', '/Mcp/']) {
    const seen: string[] = [];
    let observed: string | undefined;
    const ctx = ctxFor(path);
    await mcpOauthMiddleware({}, { strapi: strapiFor(async () => ({ valid: true, adminAccessKey: 'ADMIN-KEY', grantId: 1 }), seen) })(
      ctx,
      async () => {
        observed = ctx.request.headers.authorization;
      }
    );
    assert.deepEqual(seen, ['mcp_at_test'], path);
    assert.equal(observed, 'Bearer ADMIN-KEY', path);
    assert.equal(ctx.request.headers.authorization, 'Bearer mcp_at_test', path);
  }
});

test('the caller header is restored even when downstream throws', async () => {
  const ctx = ctxFor('/mcp');
  const handler = mcpOauthMiddleware({}, { strapi: strapiFor(async () => ({ valid: true, adminAccessKey: 'ADMIN-KEY', grantId: 1 })) });
  await assert.rejects(() => handler(ctx, async () => Promise.reject(new Error('boom'))), /boom/);
  assert.equal(ctx.request.headers.authorization, 'Bearer mcp_at_test');
});

test('other paths and methods bypass untouched', async () => {
  const seen: string[] = [];
  const strapi = strapiFor(async () => ({ valid: true, adminAccessKey: 'ADMIN-KEY', grantId: 1 }), seen);
  let nexted = 0;
  await mcpOauthMiddleware({}, { strapi })(ctxFor('/mcp/sessions'), async () => {
    nexted += 1;
  });
  await mcpOauthMiddleware({}, { strapi })(ctxFor('/mcp', 'GET'), async () => {
    nexted += 1;
  });
  assert.equal(nexted, 2);
  assert.deepEqual(seen, []);
});
