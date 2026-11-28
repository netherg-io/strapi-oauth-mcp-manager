// Minted sessions (allowUserPermissions: true): DCR -> authorize with "user" ->
// token -> /mcp -> refresh, plus minted-lifespan and block-then-unblock checks.
// Run with ALLOW_USER_PERMISSIONS=true in the Strapi app config.
import {
  BASE, ADMIN_PASSWORD, adminSession, authorize, check, deleteClient, exchangeCode,
  finish, mcp, pkce, refresh, registerClient,
} from './helpers.mjs';

const REDIRECT = 'http://localhost:33418/callback';
const PASSWORD = 'E2eUser123!';
const superAdmin = await adminSession();

const roles = (await superAdmin.call('GET', '/admin/roles')).body.data;
const editorRole = roles.find((r) => r.code === 'strapi-editor').id;
const email = 'e2e-mint@example.com';
let user = (await superAdmin.call('GET', `/admin/users?filters[email][$eq]=${encodeURIComponent(email)}`)).body.data.results[0];
if (!user) {
  const created = (await superAdmin.call('POST', '/admin/users', { firstname: 'E2E', lastname: 'Mint', email, roles: [editorRole] })).body.data;
  await fetch(`${BASE}/admin/register`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ registrationToken: created.registrationToken, userInfo: { firstname: 'E2E', lastname: 'Mint', password: PASSWORD } }),
  });
  user = (await superAdmin.call('GET', `/admin/users?filters[email][$eq]=${encodeURIComponent(email)}`)).body.data.results[0];
}
await superAdmin.call('PUT', `/admin/users/${user.id}`, { isActive: true });

const reg = (await registerClient({ client_name: 'E2E mint', redirect_uris: [REDIRECT], token_endpoint_auth_method: 'none' })).body;
check('registration returns 201', !!reg.client_id, reg.client_id ?? '');

const { verifier, challenge } = pkce();
const authParams = { response_type: 'code', client_id: reg.client_id, redirect_uri: REDIRECT, code_challenge: challenge, code_challenge_method: 'S256' };
const flow = await authorize({ authParams, email, password: PASSWORD, access: 'user' });
check('mint option is offered', flow.offersUser === true);
check('approve with user permissions redirects with code', flow.response.status === 302 && !!flow.code);

const tokenRes = await exchangeCode({ code: flow.code, redirect_uri: REDIRECT, client_id: reg.client_id, code_verifier: verifier });
check('code exchange returns tokens', tokenRes.status === 200 && tokenRes.body.access_token?.startsWith('mcp_at_'));
const tokens = tokenRes.body;

const listRes = await mcp(tokens.access_token, 'tools/list');
const tools = (listRes.rpc?.result?.tools ?? []).map((t) => t.name).filter((n) => n !== 'log');
check(
  'minted session reaches /mcp and lists content-manager tools',
  listRes.status === 200 && tools.includes('list_article') && tools.includes('update_article'),
  tools.join(', ')
);
const refreshed = await refresh({ refresh_token: tokens.refresh_token, client_id: reg.client_id });
check('minted session refreshes', refreshed.status === 200 && !!refreshed.body.access_token);
const current = refreshed.body;

// Finding 2: the minted admin token must cover the 90-day session, not just the 30-day refresh TTL.
const tokenList = (await superAdmin.call('GET', '/admin/admin-tokens')).body.data;
const minted = tokenList.find((t) => typeof t.name === 'string' && t.name.startsWith('MCP OAuth') && t.name.includes(email));
check('a minted admin token exists', !!minted, minted?.name ?? '');
if (minted?.expiresAt) {
  const days = (new Date(minted.expiresAt).getTime() - Date.now()) / (24 * 60 * 60 * 1000);
  check('minted token covers the session lifetime (not just 30d)', days > 80 && days <= 91, `${days.toFixed(1)}d`);
} else {
  check('minted token covers the session lifetime (not just 30d)', false, 'no expiresAt');
}

// Finding 3: deactivate then reactivate with no OAuth request in between still kills the session.
await superAdmin.call('PUT', `/admin/users/${user.id}`, { isActive: false });
await superAdmin.call('PUT', `/admin/users/${user.id}`, { isActive: true });
check('old access token is dead after deactivate+reactivate', (await mcp(current.access_token, 'tools/list')).status === 401);
check('refresh is dead after deactivate+reactivate', (await refresh({ refresh_token: current.refresh_token, client_id: reg.client_id })).status === 400);

await deleteClient(superAdmin, reg.client_id);
finish();
