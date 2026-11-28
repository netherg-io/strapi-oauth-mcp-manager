import assert from 'node:assert/strict';
import { test } from 'node:test';
import { renderAuthorizePage } from '../../server/src/views/authorize-page';

const page = (redirectUri: string) =>
  renderAuthorizePage({
    clientName: 'Client',
    redirectUri,
    resource: 'http://localhost:1337/mcp',
    registrationType: 'dynamic',
    params: { response_type: 'code', client_id: 'id', redirect_uri: redirectUri },
  });

test('a lookalike scheme is shown with its scheme, not the impersonated host', () => {
  const html = page('evil://claude.ai/cb');
  assert.match(html, /<dd>evil:\/\/claude\.ai<\/dd>/);
  assert.doesNotMatch(html, /<dd>claude\.ai<\/dd>/);
});

test('https redirects still show just the host', () => {
  assert.match(page('https://app.example.com/cb'), /<dd>app\.example\.com<\/dd>/);
});

test('loopback http shows its scheme and host', () => {
  assert.match(page('http://localhost:3020/callback'), /<dd>http:\/\/localhost:3020<\/dd>/);
});
