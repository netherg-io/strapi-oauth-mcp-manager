import assert from 'node:assert/strict';
import { test } from 'node:test';
import bootstrap from '../../server/src/bootstrap';
import pluginConfig from '../../server/src/config';
import oauthService from '../../server/src/services/oauth';
import { hashToken } from '../../server/src/utils/crypto';
import { inMemoryStrapi } from './helpers/in-memory-strapi';

test('registered secrets are stored hashed but verify with the plaintext', async () => {
  const { strapi, clients } = inMemoryStrapi({});
  const service = oauthService({ strapi });
  const { clientId, clientSecret } = await service.registerClient({
    redirectUris: ['https://app.example.com/cb'],
    tokenEndpointAuthMethod: 'client_secret_basic',
  });
  assert.ok(clientSecret);
  assert.equal(clients[0].clientSecret, hashToken(clientSecret!));
  const client = await service.authenticateClient(clientId, clientSecret);
  assert.equal(client.clientId, clientId);
  await assert.rejects(() => service.authenticateClient(clientId, 'wrong-secret'), /Invalid client credentials/);
});

test('admin-created secrets are stored hashed', async () => {
  const { strapi, clients } = inMemoryStrapi({});
  const service = oauthService({ strapi });
  const { clientSecret } = await service.createClient({
    name: 'Manual',
    redirectUris: ['https://app.example.com/cb'],
    confidential: true,
    actingUserId: 1,
  });
  assert.ok(clientSecret);
  assert.equal(clients[0].clientSecret, hashToken(clientSecret!));
});

test('bootstrap hashes plaintext secrets in place and leaves hashes alone', async () => {
  const hashed = hashToken('already-secret');
  const world = inMemoryStrapi({
    clients: [
      { id: 1, name: 'Plain', clientId: 'plain', clientSecret: 'mcp_secret_plaintext', redirectUris: [], tokenEndpointAuthMethod: 'client_secret_post', registrationType: 'dynamic', active: true },
      { id: 2, name: 'Hashed', clientId: 'hashed', clientSecret: hashed, redirectUris: [], tokenEndpointAuthMethod: 'client_secret_post', registrationType: 'dynamic', active: true },
      { id: 3, name: 'Public', clientId: 'public', clientSecret: null, redirectUris: [], tokenEndpointAuthMethod: 'none', registrationType: 'dynamic', active: true },
      { id: 4, name: 'Empty', clientId: 'empty', clientSecret: '', redirectUris: [], tokenEndpointAuthMethod: 'none', registrationType: 'dynamic', active: true },
    ],
  });
  const infos: string[] = [];
  const strapi = {
    ...world.strapi,
    ai: { mcp: { isEnabled: () => true } },
    db: { ...world.strapi.db, lifecycles: { subscribe() {} } },
    config: {
      get: (key: string) => {
        if (key === 'plugin::strapi-oauth-mcp-manager') return { ...pluginConfig.default, cleanupIntervalMs: 0 };
        if (key === 'admin.secrets.encryptionKey') return 'encryption-key';
        return undefined;
      },
    },
    server: { use() {}, routes() {} },
    plugin: () => ({ controller: () => ({}), service: () => ({}) }),
  } as any;
  (strapi.log.info as any) = (message: string) => infos.push(message);
  await bootstrap({ strapi });
  assert.equal(world.clients[0].clientSecret, hashToken('mcp_secret_plaintext'));
  assert.equal(world.clients[1].clientSecret, hashed);
  assert.equal(world.clients[2].clientSecret, null);
  assert.equal(world.clients[3].clientSecret, '');
  assert.ok(infos.some((message) => message.includes('Hashed 1 plaintext client secret')));
});

test('authenticateClient lazily hashes an unmigrated plaintext secret on match', async () => {
  const world = inMemoryStrapi({
    clients: [
      {
        id: 1,
        name: 'Unmigrated',
        clientId: 'mcp_client_plain',
        clientSecret: 'mcp_secret_plaintext',
        redirectUris: [],
        tokenEndpointAuthMethod: 'client_secret_post',
        registrationType: 'manual',
        active: true,
      },
    ],
  });
  const service = oauthService({ strapi: world.strapi });

  await assert.rejects(() => service.authenticateClient('mcp_client_plain', 'wrong-secret'), /Invalid client credentials/);
  assert.equal(world.clients[0].clientSecret, 'mcp_secret_plaintext');

  const client = await service.authenticateClient('mcp_client_plain', 'mcp_secret_plaintext');
  assert.equal(client.clientId, 'mcp_client_plain');
  assert.equal(world.clients[0].clientSecret, hashToken('mcp_secret_plaintext'));

  const again = await service.authenticateClient('mcp_client_plain', 'mcp_secret_plaintext');
  assert.equal(again.clientId, 'mcp_client_plain');
});
