/**
 * OAuth service
 *
 * Authorization server logic for the official Strapi MCP server. Each approved
 * authorization becomes a "grant": an OAuth access/refresh token pair backed by
 * an admin token owned by the admin user who approved it. Usually that is a
 * token the user created in Settings → Admin Tokens and picked on the consent page;
 * optionally the plugin mints one carrying the user's full permissions. The MCP
 * gate swaps the OAuth access token for the admin token, so core's /mcp handler
 * authenticates it like any other admin token.
 *
 * Because every backing token is owned by the approving user, deactivating or
 * deleting that user cuts off all of their MCP sessions.
 */

import type { Core } from '@strapi/strapi';
import { PLUGIN_ID } from '../pluginId';
import type { PluginConfig } from '../config';
import { extractBearerToken } from '../utils/bearer';
import { TOKEN_PREFIX, generateToken, hashToken, safeEqual, verifyPkce } from '../utils/crypto';
import { normalizeRedirectUris } from '../utils/url';
import { OAuthError } from '../utils/oauth-error';
import { getLineProvider } from '../identity';
import {
  TOKEN_TYPE_ACCESS_TOKEN,
  TOKEN_TYPE_ID_TOKEN,
  applyClientRules,
  assertCanSetClientToken,
  endUserProviderOf,
  maskSubject,
  type EndUserProvider,
} from '../utils/end-user';

export { OAuthError };

const UID = {
  client: `plugin::${PLUGIN_ID}.mcp-oauth-client`,
  code: `plugin::${PLUGIN_ID}.mcp-oauth-code`,
  grant: `plugin::${PLUGIN_ID}.mcp-oauth-token`,
} as const;

export type TokenEndpointAuthMethod = 'client_secret_basic' | 'client_secret_post' | 'none';

export interface OAuthClient {
  id: number;
  name: string;
  clientId: string;
  clientSecret?: string | null;
  redirectUris: string[];
  tokenEndpointAuthMethod: TokenEndpointAuthMethod;
  registrationType: 'manual' | 'dynamic';
  /** When set, every session for this client uses this admin token, and only its owner can approve. */
  adminTokenId?: number | null;
  /** "line" clients sign customers in with LINE through token exchange; "none" clients are for staff. */
  endUserProvider: EndUserProvider;
  active: boolean;
}

export interface SelectableToken {
  id: number;
  name: string;
  description?: string | null;
  expiresAt?: string | null;
}

export type AccessTokenResult =
  | { valid: true; adminAccessKey: string; grantId: number }
  | { valid: false; reason: string };

const MINTED_TOKEN_PREFIX = 'MCP OAuth · ';

const DAY_MS = 24 * 60 * 60 * 1000;
/** The only lifespans Strapi accepts for admin tokens (plus null for never). */
const ADMIN_TOKEN_LIFESPAN_PRESETS_MS = [7 * DAY_MS, 30 * DAY_MS, 90 * DAY_MS];

/** What a customer's app is told when LINE sign-in fails for a reason only an admin can fix. */
const LINE_SIGN_IN_UNAVAILABLE = "LINE sign-in isn't available right now. Try again later.";

const toIso = (secondsFromNow: number) => new Date(Date.now() + secondsFromNow * 1000).toISOString();
const isExpired = (date: string | Date | null | undefined) => !date || new Date(date).getTime() <= Date.now();
const unknownOrInactiveClient = () => new OAuthError('invalid_client', 'Unknown or inactive client', 401);

/** How many rotated refresh-token hashes a grant keeps: every rotation is remembered for the grant's life. */
const MAX_ROTATED_HASHES = 2500;

const oauthService = ({ strapi }: { strapi: Core.Strapi }) => {
  const config = (): PluginConfig => strapi.config.get(`plugin::${PLUGIN_ID}`) as PluginConfig;
  const adminTokens = () => strapi.service('admin::api-token-admin') as any;
  const revokedBeforeMemory = new Map<number, number>();
  const revokedBeforeKey = (adminUserId: number) => `user-revoked-before:${adminUserId}`;
  const pluginStore = () => (strapi as any).store?.({ type: 'plugin', name: PLUGIN_ID });

  const getUserRevokedBefore = async (adminUserId: number): Promise<number> => {
    const mem = revokedBeforeMemory.get(adminUserId) ?? 0;
    const store = pluginStore();
    if (!store) {
      return mem;
    }
    try {
      const stored = await store.get({ key: revokedBeforeKey(adminUserId) });
      const persisted = typeof stored === 'number' && Number.isFinite(stored) ? stored : 0;
      const best = Math.max(mem, persisted);
      if (best > mem) {
        revokedBeforeMemory.set(adminUserId, best);
      }
      return best;
    } catch (error) {
      strapi.log.error(`[${PLUGIN_ID}] Could not read revocation timestamp for user ${adminUserId}: ${(error as Error).message}`);
      return mem;
    }
  };

  const isRevokedForUser = async (grant: any): Promise<boolean> => {
    const revokedBefore = await getUserRevokedBefore(grant.adminUserId);
    if (!revokedBefore) {
      return false;
    }
    if (!grant.createdAt) {
      return true;
    }
    return new Date(grant.createdAt).getTime() <= revokedBefore;
  };

  const normalizeClient = (row: any): OAuthClient => ({
    ...row,
    redirectUris: normalizeRedirectUris(row.redirectUris),
    // A client without a secret can only ever authenticate as a public client.
    tokenEndpointAuthMethod: row.clientSecret ? row.tokenEndpointAuthMethod ?? 'client_secret_post' : 'none',
    endUserProvider: endUserProviderOf(row.endUserProvider),
  });

  /**
   * Mint an admin token owned by `userId`, carrying that user's current
   * permissions. Core clamps it to the user's ceiling and keeps it in sync
   * when the user's roles change.
   */
  const mintAdminToken = async (userId: number, client: OAuthClient) => {
    if (!strapi.config.get('admin.secrets.encryptionKey')) {
      throw new OAuthError(
        'server_error',
        'admin.secrets.encryptionKey is not configured, so MCP OAuth grants cannot be stored. Set ENCRYPTION_KEY and restart Strapi.',
        500
      );
    }

    const user = await strapi.db.query('admin::user').findOne({ where: { id: userId }, populate: ['roles'] });
    if (!user || user.isActive !== true || user.blocked === true) {
      throw new OAuthError('invalid_grant', 'The authorizing admin user is no longer active');
    }

    const permissionService = strapi.service('admin::permission') as any;
    const knownActions = new Set<string>(permissionService.actionProvider.keys());
    const userPermissions: any[] = await permissionService.findUserPermissions(user);
    const adminPermissions = userPermissions
      .filter((p) => knownActions.has(p.action))
      .map((p) => ({
        action: p.action,
        subject: p.subject ?? null,
        properties: p.properties ?? {},
        conditions: p.conditions ?? [],
      }));

    const suffix = generateToken('', 4);
    const name = `${MINTED_TOKEN_PREFIX}${client.name.slice(0, 40)} · ${user.email} · ${suffix}`;

    // A minted token must die with the grant at the latest: Strapi takes milliseconds,
    // but only accepts the 7/30/90-day presets. Use the smallest preset covering the
    // grant's absolute lifetime (capped at 90 days); the exact cap is enforced on
    // refresh and resolve, so a covering preset never ends the session early.
    const grantTtlMs = Math.min(((config() as any).maxSessionTtl ?? config().refreshTokenTtl) * 1000, 90 * DAY_MS);
    const lifespan = ADMIN_TOKEN_LIFESPAN_PRESETS_MS.find((preset) => preset >= grantTtlMs) ?? 90 * DAY_MS;

    return adminTokens().create(
      {
        kind: 'admin',
        name,
        description: `Issued by ${PLUGIN_ID} when ${user.email} authorized "${client.name}" (${client.clientId}). Revoking it disconnects that client.`,
        lifespan,
        adminPermissions,
        adminUserOwner: user.id,
      },
      user
    );
  };

  const revokeAdminToken = async (adminTokenId: number) => {
    try {
      const existing = await adminTokens().getById(adminTokenId);
      if (existing) {
        await adminTokens().revoke(adminTokenId);
      }
    } catch (error) {
      strapi.log.warn(`[${PLUGIN_ID}] Could not revoke admin token ${adminTokenId}: ${(error as Error).message}`);
    }
  };

  const isActiveUser = async (userId: number) => {
    const user = await strapi.db.query('admin::user').findOne({ where: { id: userId }, select: ['id', 'isActive', 'blocked'] });
    return Boolean(user && user.isActive === true && user.blocked !== true);
  };

  /** Absolute session cap: a grant dies maxSessionTtl after it was created, however fresh its tokens are. */
  const isSessionExpired = (grant: any) => {
    if (!grant.createdAt) {
      return false;
    }
    const maxSessionTtl = config().maxSessionTtl ?? 90 * 24 * 60 * 60;
    return Date.now() - new Date(grant.createdAt).getTime() > maxSessionTtl * 1000;
  };

  const ownerIdOf = (token: any) => {
    const owner = token?.adminUserOwner;
    return owner === null || owner === undefined ? null : Number(typeof owner === 'object' ? owner.id : owner);
  };

  /** Load an admin token the user owns, with its decrypted key. Throws OAuthError if it can't back a session. */
  const loadOwnedToken = async (tokenId: number, userId: number) => {
    const token = await adminTokens().getById(tokenId, { includeDecryptedKey: true });
    if (!token || token.kind !== 'admin' || ownerIdOf(token) !== userId) {
      throw new OAuthError('invalid_grant', 'The selected admin token no longer exists or is not yours');
    }
    if (token.expiresAt && new Date(token.expiresAt).getTime() <= Date.now()) {
      throw new OAuthError('invalid_grant', 'The selected admin token has expired');
    }
    if (!token.accessKey) {
      throw new OAuthError(
        'invalid_grant',
        'The selected admin token cannot be used because its key cannot be read. Regenerate it in Settings → Admin Tokens.'
      );
    }
    return token;
  };

  /**
   * Every LINE client accepts ID tokens from the one configured LINE channel, so a customer could
   * sign in through any active one and get its admin token. Allow one active LINE client at a time.
   */
  const assertNoOtherActiveLineClient = async (exceptId?: number) => {
    const active = await strapi.db.query(UID.client).findMany({
      where: { endUserProvider: 'line', active: true },
      select: ['id', 'name'],
    });
    const other = active.find((client: any) => client.id !== exceptId);
    if (other) {
      throw new OAuthError(
        'invalid_request',
        `Only one LINE client can be active at a time. LINE clients all accept ID tokens from the one configured LINE channel, so they're interchangeable. Deactivate or delete "${other.name}" first.`
      );
    }
  };

  /**
   * The client's mapped admin token can't back a customer session (token exchange check 5). Only an
   * admin can fix that, so the log says how, and the customer's app gets a generic 503.
   */
  const lineSignInUnavailable = (client: OAuthClient, problemAndFix: string) => {
    strapi.log.warn(`[${PLUGIN_ID}] LINE sign-in failed for client "${client.name}" (${client.clientId}): ${problemAndFix}`);
    return new OAuthError('temporarily_unavailable', LINE_SIGN_IN_UNAVAILABLE, 503);
  };

  const issueTokens = ({ refresh = true, ttl }: { refresh?: boolean; ttl?: number } = {}) => {
    const { accessTokenTtl, refreshTokenTtl } = config();
    const lifetime = ttl ?? accessTokenTtl;
    const accessToken = generateToken(TOKEN_PREFIX.accessToken);
    const refreshToken = refresh ? generateToken(TOKEN_PREFIX.refreshToken) : null;
    const expiresAt = toIso(lifetime);
    return {
      accessToken,
      refreshToken,
      row: {
        accessTokenHash: hashToken(accessToken),
        refreshTokenHash: refreshToken ? hashToken(refreshToken) : null,
        expiresAt,
        // Without a refresh token the grant ends with its access token. Cleanup and the admin page read this date.
        refreshExpiresAt: refreshToken ? toIso(refreshTokenTtl) : expiresAt,
      },
      response: (scope?: string | null) => ({
        access_token: accessToken,
        token_type: 'Bearer',
        expires_in: lifetime,
        ...(refreshToken ? { refresh_token: refreshToken } : {}),
        ...(scope ? { scope } : {}),
      }),
    };
  };

  return {
    async findClient(clientId: string): Promise<OAuthClient | null> {
      if (!clientId) {
        return null;
      }
      const row = await strapi.db.query(UID.client).findOne({ where: { clientId, active: true } });
      return row ? normalizeClient(row) : null;
    },

    /**
     * Authenticate a client at the token/revocation endpoints. Confidential clients
     * must present their secret; public clients rely on PKCE instead.
     */
    async authenticateClient(clientId: string | undefined, clientSecret: string | undefined) {
      const client = await this.findClient(clientId ?? '');
      if (!client) {
        throw unknownOrInactiveClient();
      }
      if (client.tokenEndpointAuthMethod !== 'none') {
        if (!clientSecret || !client.clientSecret) {
          throw new OAuthError('invalid_client', 'Invalid client credentials', 401);
        }
        const hashed = hashToken(clientSecret);
        if (/^[0-9a-f]{64}$/.test(client.clientSecret)) {
          if (!safeEqual(hashed, client.clientSecret)) {
            throw new OAuthError('invalid_client', 'Invalid client credentials', 401);
          }
        } else {
          if (!safeEqual(clientSecret, client.clientSecret)) {
            throw new OAuthError('invalid_client', 'Invalid client credentials', 401);
          }
          // Lazy migration when bootstrap's scan failed: re-hash on first successful auth.
          await strapi.db
            .query(UID.client)
            .update({ where: { id: client.id }, data: { clientSecret: hashed } })
            .catch((error) =>
              strapi.log.warn(`[${PLUGIN_ID}] Could not hash plaintext client secret for ${client.clientId}: ${(error as Error).message}`)
            );
        }
      }
      return client;
    },

    /** RFC 7591 dynamic client registration. */
    async registerClient(input: {
      clientName?: string;
      redirectUris: string[];
      tokenEndpointAuthMethod: TokenEndpointAuthMethod;
    }) {
      const existing = await strapi.db.query(UID.client).count({ where: { registrationType: 'dynamic' } });
      if (existing >= (config().maxDynamicClients ?? 500)) {
        // Full: evict the oldest dynamic client that holds no grants, so legitimate onboarding
        // is not blocked for 24h by a flood. If every client holds a grant, refuse instead.
        const oldest = await strapi.db.query(UID.client).findMany({
          where: { registrationType: 'dynamic' },
          orderBy: { createdAt: 'asc' },
          select: ['id', 'clientId'],
        });
        let evicted = false;
        for (const candidate of oldest as any[]) {
          const grantCount = await strapi.db.query(UID.grant).count({ where: { clientId: candidate.clientId } });
          if (grantCount === 0) {
            await strapi.db.query(UID.client).delete({ where: { id: candidate.id } });
            evicted = true;
            break;
          }
        }
        if (!evicted) {
          throw new OAuthError('invalid_client_metadata', 'Too many registered clients. Try again later.', 429);
        }
      }
      const clientId = generateToken(TOKEN_PREFIX.clientId, 16);
      const clientSecret =
        input.tokenEndpointAuthMethod === 'none' ? null : generateToken(TOKEN_PREFIX.clientSecret);

      // The secret is shown once: only its hash is stored.
      await strapi.db.query(UID.client).create({
        data: {
          name: (input.clientName || 'Unnamed MCP client').slice(0, 100),
          clientId,
          clientSecret: clientSecret ? hashToken(clientSecret) : null,
          redirectUris: input.redirectUris,
          tokenEndpointAuthMethod: input.tokenEndpointAuthMethod,
          registrationType: 'dynamic',
          active: true,
        },
      });

      return { clientId, clientSecret };
    },

    async createAuthorizationCode(input: {
      client: OAuthClient;
      adminUserId: number;
      /** Admin token the user picked, or null for "all of my permissions". */
      adminTokenId: number | null;
      redirectUri: string;
      codeChallenge?: string;
      codeChallengeMethod?: string;
      scope?: string;
      resource?: string;
    }) {
      const code = generateToken(TOKEN_PREFIX.code);
      await strapi.db.query(UID.code).create({
        data: {
          codeHash: hashToken(code),
          clientId: input.client.clientId,
          adminUserId: input.adminUserId,
          adminTokenId: input.adminTokenId,
          redirectUri: input.redirectUri,
          codeChallenge: input.codeChallenge ?? null,
          codeChallengeMethod: input.codeChallenge ? input.codeChallengeMethod ?? 'S256' : null,
          scope: input.scope ?? null,
          resource: input.resource ?? null,
          expiresAt: toIso(config().authorizationCodeTtl),
        },
      });
      return code;
    },

    async exchangeAuthorizationCode(
      client: OAuthClient,
      params: { code?: string; redirectUri?: string; codeVerifier?: string }
    ) {
      if (!params.code) {
        throw new OAuthError('invalid_request', 'code is required');
      }

      const codeRow = await strapi.db.query(UID.code).findOne({ where: { codeHash: hashToken(params.code) } });
      if (!codeRow) {
        throw new OAuthError('invalid_grant', 'Invalid authorization code');
      }
      // Consume atomically: two parallel requests find the same row, but only one
      // deletes it. The loser gets count 0 and the same invalid_grant.
      const { count } = await strapi.db.query(UID.code).deleteMany({ where: { id: codeRow.id } });
      if (count !== 1) {
        throw new OAuthError('invalid_grant', 'Invalid authorization code');
      }

      if (codeRow.clientId !== client.clientId) {
        throw new OAuthError('invalid_grant', 'Invalid authorization code');
      }
      if (isExpired(codeRow.expiresAt)) {
        throw new OAuthError('invalid_grant', 'Authorization code expired');
      }
      if (codeRow.redirectUri !== params.redirectUri) {
        throw new OAuthError('invalid_grant', 'redirect_uri does not match the authorization request');
      }
      // Codes are only issued for PKCE requests now; older ones without a challenge are spent.
      if (!codeRow.codeChallenge || !params.codeVerifier || !verifyPkce(params.codeVerifier, codeRow.codeChallenge)) {
        throw new OAuthError('invalid_grant', 'PKCE verification failed');
      }

      if (!(await isActiveUser(codeRow.adminUserId))) {
        throw new OAuthError('invalid_grant', 'The authorizing admin user is no longer active');
      }

      if (client.adminTokenId && codeRow.adminTokenId !== client.adminTokenId) {
        throw new OAuthError('invalid_grant', 'The admin token for this client changed. Authorize again.');
      }

      const ownsAdminToken = !codeRow.adminTokenId;
      if (ownsAdminToken && !config().allowUserPermissions) {
        throw new OAuthError('invalid_grant', 'Sessions must use an admin token');
      }
      const adminToken = ownsAdminToken
        ? await mintAdminToken(codeRow.adminUserId, client)
        : await loadOwnedToken(codeRow.adminTokenId, codeRow.adminUserId);
      const tokens = issueTokens();

      try {
        await strapi.db.query(UID.grant).create({
          data: {
            ...tokens.row,
            clientId: client.clientId,
            adminUserId: codeRow.adminUserId,
            adminTokenId: adminToken.id,
            ownsAdminToken,
            adminKeyHash: hashToken(adminToken.accessKey),
            scope: codeRow.scope,
            resource: codeRow.resource,
          },
        });
      } catch (error) {
        if (ownsAdminToken) {
          await revokeAdminToken(adminToken.id);
        }
        throw error;
      }

      strapi.log.info(
        `[${PLUGIN_ID}] Issued MCP grant for client "${client.name}" using ${ownsAdminToken ? 'a minted' : 'the selected'} admin token ${adminToken.id}`
      );
      return tokens.response(codeRow.scope);
    },

    /** Refresh token rotation: the old refresh token stops working immediately. */
    async refreshGrant(client: OAuthClient, refreshToken?: string) {
      if (!refreshToken) {
        throw new OAuthError('invalid_request', 'refresh_token is required');
      }

      const presentedHash = hashToken(refreshToken);
      const grant = await strapi.db.query(UID.grant).findOne({
        where: { refreshTokenHash: presentedHash, clientId: client.clientId },
      });
      if (!grant) {
        await this.handleRefreshTokenReuse(client, presentedHash);
        throw new OAuthError('invalid_grant', 'Invalid refresh token');
      }
      if (isExpired(grant.refreshExpiresAt)) {
        await this.revokeGrant(grant.id);
        throw new OAuthError('invalid_grant', 'Refresh token expired');
      }
      if (isSessionExpired(grant)) {
        await this.revokeGrant(grant.id);
        throw new OAuthError('invalid_grant', 'The session has expired');
      }
      if (await isRevokedForUser(grant)) {
        await this.revokeGrant(grant.id);
        throw new OAuthError('invalid_grant', 'This authorization was revoked');
      }
      const adminToken = await adminTokens().getById(grant.adminTokenId, { includeDecryptedKey: true });
      if (!adminToken || !(await isActiveUser(grant.adminUserId))) {
        await this.revokeGrant(grant.id);
        throw new OAuthError('invalid_grant', 'This authorization was revoked');
      }
      // The backing token may have been regenerated or given an expiry since the grant was issued.
      if (!adminToken.accessKey || (grant.adminKeyHash && !safeEqual(hashToken(adminToken.accessKey), grant.adminKeyHash))) {
        await this.revokeGrant(grant.id);
        throw new OAuthError('invalid_grant', 'This authorization was revoked');
      }
      if (adminToken.expiresAt && new Date(adminToken.expiresAt).getTime() <= Date.now()) {
        await this.revokeGrant(grant.id);
        throw new OAuthError('invalid_grant', 'The admin token behind this session has expired');
      }

      // Rotate atomically: only one request can swap out a given refresh token. A concurrent
      // request with the same token matches no row and gets invalid_grant. Every rotation is
      // remembered for the grant's life (capped): reusing any of them outside the window revokes.
      const tokens = issueTokens();
      const rotatedAt = new Date().toISOString();
      const rotated = [...(grant.rotatedRefreshTokenHashes ?? []), { hash: presentedHash, at: rotatedAt }];
      if (rotated.length > MAX_ROTATED_HASHES) {
        // Too many rotations to track safely: end the session so a new one starts fresh.
        await this.revokeGrant(grant.id);
        throw new OAuthError('invalid_grant', 'Too many refreshes; authorize again');
      }
      const { count } = await strapi.db.query(UID.grant).updateMany({
        where: { id: grant.id, refreshTokenHash: presentedHash },
        data: {
          ...tokens.row,
          previousRefreshTokenHash: presentedHash,
          rotatedAt,
          rotatedRefreshTokenHashes: rotated,
        },
      });
      if (count !== 1) {
        throw new OAuthError('invalid_grant', 'Invalid refresh token');
      }
      return tokens.response(grant.scope);
    },

    /**
     * RFC 8693 token exchange: a customer's LINE ID token for a short-lived MCP session. The
     * session runs with the client's mapped admin token and remembers the customer (`subject`),
     * which tool plugins read with resolveSubject. No refresh token: the app exchanges again.
     */
    async exchangeIdToken(
      client: OAuthClient,
      params: { subjectToken?: string; subjectTokenType?: string; resource?: string }
    ) {
      if (client.endUserProvider !== 'line') {
        throw new OAuthError('unauthorized_client', 'This client is not set up for LINE sign-in');
      }
      const provider = getLineProvider(config(), strapi.log);
      if (!provider) {
        throw new OAuthError('unauthorized_client', 'LINE sign-in is not configured');
      }
      if (!params.subjectToken || params.subjectTokenType !== TOKEN_TYPE_ID_TOKEN) {
        throw new OAuthError(
          'invalid_request',
          `subject_token (a LINE ID token) and subject_token_type=${TOKEN_TYPE_ID_TOKEN} are required`
        );
      }
      const { subject } = await provider.verify(params.subjectToken);

      const mapped = await this.getMappedToken(client);
      if (!mapped || mapped.missing || mapped.ownerId === null) {
        const problem = !mapped
          ? 'This client has no mapped admin token.'
          : mapped.missing
            ? "This client's mapped admin token was deleted."
            : "This client's mapped admin token has no owner.";
        throw lineSignInUnavailable(client, `${problem} Map an admin token on the MCP OAuth page.`);
      }
      if (!(await isActiveUser(mapped.ownerId))) {
        throw lineSignInUnavailable(
          client,
          "The owner of this client's admin token is no longer active. Reactivate them, or map another admin token on the MCP OAuth page."
        );
      }
      const adminToken = await loadOwnedToken(mapped.id, mapped.ownerId).catch((error) => {
        // loadOwnedToken says what's wrong with the token: expired, key unreadable, or gone.
        throw error instanceof OAuthError
          ? lineSignInUnavailable(client, `This client's admin token was refused ("${error.description}"). Map an admin token on the MCP OAuth page.`)
          : error;
      });
      const tokens = issueTokens({ refresh: false, ttl: config().endUserAccessTokenTtl });

      const grant = await strapi.db.query(UID.grant).create({
        data: {
          ...tokens.row,
          clientId: client.clientId,
          adminUserId: mapped.ownerId,
          adminTokenId: adminToken.id,
          ownsAdminToken: false,
          adminKeyHash: hashToken(adminToken.accessKey),
          scope: 'mcp',
          resource: params.resource ?? null,
          subject,
        },
      });

      // The client was checked before LINE answered, which can take seconds. Deactivating, deleting
      // or re-mapping a client changes the client row before sweeping its grants, so reading it again
      // now either sees that change or leaves this grant for the sweep to find.
      const current = await strapi.db.query(UID.client).findOne({
        where: { id: client.id },
        select: ['id', 'active', 'adminTokenId'],
      });
      if (!current || !current.active || Number(current.adminTokenId) !== Number(adminToken.id)) {
        await strapi.db.query(UID.grant).delete({ where: { id: grant.id } });
        throw !current || !current.active
          ? unknownOrInactiveClient()
          : new OAuthError('temporarily_unavailable', LINE_SIGN_IN_UNAVAILABLE, 503);
      }

      strapi.log.info(`[${PLUGIN_ID}] Issued a customer session for client "${client.name}" (${maskSubject(subject)})`);
      return { ...tokens.response('mcp'), issued_token_type: TOKEN_TYPE_ACCESS_TOKEN };
    },

    /**
     * A refresh token that was already rotated is being used again. Shortly after rotation this
     * is usually a client retrying in parallel, so only reject it. Later it suggests the token
     * leaked, so revoke the whole session. The most recent rotation is indexed
     * (previousRefreshTokenHash); older ones live on their grant (capped at MAX_ROTATED_HASHES),
     * so this fallback only scans this client's grants, only on the already-exceptional reuse path.
     */
    async handleRefreshTokenReuse(client: OAuthClient, presentedHash: string) {
      const recent = await strapi.db.query(UID.grant).findOne({
        where: { previousRefreshTokenHash: presentedHash, clientId: client.clientId },
        select: ['id', 'rotatedAt'],
      });
      if (recent) {
        const rotatedAt = recent.rotatedAt ? new Date(recent.rotatedAt).getTime() : 0;
        if (Date.now() - rotatedAt > config().refreshTokenReuseWindow * 1000) {
          strapi.log.warn(`[${PLUGIN_ID}] Rotated refresh token reused for client "${client.name}"; revoking the session`);
          await this.revokeGrant(recent.id);
        }
        return;
      }
      const grants = await strapi.db.query(UID.grant).findMany({
        where: { clientId: client.clientId },
        select: ['id', 'rotatedRefreshTokenHashes'],
      });
      for (const grant of grants) {
        const entry = (grant.rotatedRefreshTokenHashes ?? []).find((item: any) => item?.hash === presentedHash);
        if (entry) {
          const at = entry.at ? new Date(entry.at).getTime() : 0;
          if (Date.now() - at > config().refreshTokenReuseWindow * 1000) {
            strapi.log.warn(`[${PLUGIN_ID}] Rotated refresh token reused for client "${client.name}"; revoking the session`);
            await this.revokeGrant(grant.id);
          }
          return;
        }
      }
    },

    /**
     * Resolve an OAuth access token to the admin token behind it.
     * Returns `valid: false` for unknown, expired, or revoked tokens.
     */
    async resolveAccessToken(accessToken: string): Promise<AccessTokenResult> {
      const grant = await strapi.db.query(UID.grant).findOne({ where: { accessTokenHash: hashToken(accessToken) } });
      if (!grant) {
        return { valid: false, reason: 'unknown_token' };
      }
      if (isExpired(grant.expiresAt)) {
        return { valid: false, reason: 'token_expired' };
      }
      if (isSessionExpired(grant) || (await isRevokedForUser(grant))) {
        await this.revokeGrant(grant.id);
        return { valid: false, reason: 'grant_revoked' };
      }

      const adminToken = await adminTokens().getById(grant.adminTokenId, { includeDecryptedKey: true });
      if (!adminToken) {
        // Someone revoked the admin token in Settings; the grant is dead.
        await this.revokeGrant(grant.id);
        return { valid: false, reason: 'grant_revoked' };
      }
      if (!adminToken.accessKey) {
        strapi.log.error(
          `[${PLUGIN_ID}] Could not decrypt admin token ${grant.adminTokenId}. Did admin.secrets.encryptionKey change?`
        );
        return { valid: false, reason: 'decrypt_failed' };
      }
      if (grant.adminKeyHash && !safeEqual(hashToken(adminToken.accessKey), grant.adminKeyHash)) {
        // The token was regenerated in Settings → Admin Tokens; treat that as a revocation.
        await this.revokeGrant(grant.id);
        return { valid: false, reason: 'grant_revoked' };
      }
      if (adminToken.expiresAt && new Date(adminToken.expiresAt).getTime() <= Date.now()) {
        // The backing admin token expired (e.g. its lifespan ended); the grant is dead.
        await this.revokeGrant(grant.id);
        return { valid: false, reason: 'grant_revoked' };
      }
      // Core already rejects tokens whose owner is inactive. The approving user is the owner,
      // but revoke explicitly so reactivating the user cannot resurrect the old session.
      if (!(await isActiveUser(grant.adminUserId))) {
        await this.revokeGrant(grant.id);
        return { valid: false, reason: 'user_inactive' };
      }

      // Best effort; a failed timestamp write must not block the request.
      strapi.db
        .query(UID.grant)
        .update({ where: { id: grant.id }, data: { lastUsedAt: new Date().toISOString() } })
        .catch(() => {});

      return { valid: true, adminAccessKey: adminToken.accessKey, grantId: grant.id };
    },

    /**
     * Which customer holds this MCP session: the grant's subject (e.g. "line:U…"). null means there is
     * no verified customer (a staff session, a plain admin token, or an unknown or expired token), not
     * that the caller is staff. Tool plugins pass the raw Authorization header from their handler's
     * extra.requestInfo.headers; tools see the caller's original header.
     *
     * It identifies the customer but doesn't authenticate the request, so call it only from MCP tool
     * handlers, where the middleware has already validated the session. Read-only: the middleware
     * already validated and recorded this request.
     */
    async resolveSubject(authorization: string | string[] | undefined): Promise<string | null> {
      if (typeof authorization !== 'string') {
        return null;
      }
      const token = extractBearerToken(authorization);
      if (!token || !token.startsWith(TOKEN_PREFIX.accessToken)) {
        return null;
      }
      const grant = await strapi.db.query(UID.grant).findOne({
        where: { accessTokenHash: hashToken(token) },
        select: ['id', 'subject', 'expiresAt'],
      });
      if (!grant || !grant.subject || isExpired(grant.expiresAt)) {
        return null;
      }
      return grant.subject as string;
    },

    /** RFC 7009: revoke by access or refresh token. Unknown tokens are not an error. */
    async revokeByToken(client: OAuthClient, token: string) {
      const hash = hashToken(token);
      const grant = await strapi.db.query(UID.grant).findOne({
        where: { clientId: client.clientId, $or: [{ accessTokenHash: hash }, { refreshTokenHash: hash }] },
      });
      if (grant) {
        await this.revokeGrant(grant.id);
      }
    },

    async revokeGrant(grantId: number) {
      const grant = await strapi.db.query(UID.grant).findOne({ where: { id: grantId } });
      if (!grant) {
        return false;
      }
      await strapi.db.query(UID.grant).delete({ where: { id: grantId } });
      // Only delete tokens this plugin minted. Tokens the user picked stay in Settings.
      if (grant.ownsAdminToken) {
        await revokeAdminToken(grant.adminTokenId);
      }
      return true;
    },

    /**
     * The admin token mapped to a client, with its owner. `missing` means a token was mapped
     * but has since been deleted, so the client must not connect until an admin fixes it.
     */
    async getMappedToken(client: OAuthClient): Promise<{ id: number; name: string; ownerId: number | null; missing: boolean } | null> {
      if (!client.adminTokenId) {
        return null;
      }
      const token = await strapi.db.query('admin::api-token').findOne({
        where: { id: client.adminTokenId, kind: 'admin' },
        select: ['id', 'name', 'description', 'expiresAt'],
        populate: ['adminUserOwner'],
      });
      if (!token) {
        return { id: client.adminTokenId, name: '', ownerId: null, missing: true };
      }
      return { id: token.id, name: token.name, ownerId: ownerIdOf(token), missing: false };
    },

    /**
     * Map an admin token to a client, or clear the mapping with null. The acting admin must own
     * the token. Existing sessions end because they may be using a different token.
     */
    async setClientToken(id: number, adminTokenId: number | null, actingUserId: number) {
      const client = await strapi.db.query(UID.client).findOne({ where: { id } });
      if (!client) {
        return null;
      }
      assertCanSetClientToken(endUserProviderOf(client.endUserProvider), adminTokenId);
      if (adminTokenId !== null) {
        const selectable = await this.listSelectableTokens(actingUserId);
        if (!selectable.some((t) => t.id === adminTokenId)) {
          throw new OAuthError('invalid_request', 'You can only map an admin token you own');
        }
      }
      if ((client.adminTokenId ?? null) !== adminTokenId) {
        // Update before sweeping: a token exchange in flight re-reads the client (see exchangeIdToken).
        await strapi.db.query(UID.client).update({ where: { id }, data: { adminTokenId } });
        await this.revokeClientGrants(client.clientId);
      }
      return { id, adminTokenId };
    },

    /** Drop sessions backed by an admin token that no longer exists (deleted in Settings or with its owner). */
    async removeGrantsForAdminToken(adminTokenId: number) {
      const { count } = await strapi.db.query(UID.grant).deleteMany({ where: { adminTokenId } });
      if (count) {
        strapi.log.info(`[${PLUGIN_ID}] Ended ${count} MCP session(s) because admin token ${adminTokenId} was deleted`);
      }
      return count;
    },

    /** Record a fail-safe watermark synchronously before deleting grants for a deactivated/deleted user. */
    markUserRevoked(adminUserId: number): Promise<void> {
      const timestamp = Math.max(Date.now(), revokedBeforeMemory.get(adminUserId) ?? 0);
      revokedBeforeMemory.set(adminUserId, timestamp);
      const store = pluginStore();
      if (!store) {
        return Promise.resolve();
      }
      return store.set({ key: revokedBeforeKey(adminUserId), value: timestamp }).catch((error: Error) => {
        strapi.log.error(`[${PLUGIN_ID}] Could not persist revocation timestamp for user ${adminUserId}: ${error.message}`);
      });
    },

    /** Revoke every session a user approved. Returns how many were revoked. */
    async revokeUserGrants(adminUserId: number) {
      const grants = await strapi.db.query(UID.grant).findMany({ where: { adminUserId }, select: ['id'] });
      for (const grant of grants) {
        await this.revokeGrant(grant.id);
      }
      return grants.length;
    },

    /** Admin tokens the user may attach to a session: their own, unexpired, not minted by this plugin. */
    async listSelectableTokens(userId: number): Promise<SelectableToken[]> {
      const tokens = await strapi.db.query('admin::api-token').findMany({
        where: { kind: 'admin', adminUserOwner: { id: userId } },
        select: ['id', 'name', 'description', 'expiresAt', 'encryptedKey'],
        orderBy: { name: 'asc' },
      });
      const now = Date.now();
      return tokens
        .filter((t: any) => t.encryptedKey && !t.name.startsWith(MINTED_TOKEN_PREFIX))
        .filter((t: any) => !t.expiresAt || new Date(t.expiresAt).getTime() > now)
        .map((t: any) => ({ id: t.id, name: t.name, description: t.description, expiresAt: t.expiresAt }));
    },

    async listGrants() {
      const grants = await strapi.db.query(UID.grant).findMany({
        select: ['id', 'clientId', 'adminUserId', 'adminTokenId', 'ownsAdminToken', 'scope', 'subject', 'expiresAt', 'refreshExpiresAt', 'lastUsedAt', 'createdAt'],
        orderBy: { createdAt: 'desc' },
      });
      const clientIds = [...new Set(grants.map((g: any) => g.clientId))];
      const userIds = [...new Set(grants.map((g: any) => g.adminUserId))];
      const tokenIds = [...new Set(grants.map((g: any) => g.adminTokenId))];
      const [clients, users, tokens] = await Promise.all([
        strapi.db.query(UID.client).findMany({ where: { clientId: { $in: clientIds } }, select: ['clientId', 'name'] }),
        strapi.db.query('admin::user').findMany({ where: { id: { $in: userIds } }, select: ['id', 'email', 'isActive', 'blocked'] }),
        strapi.db.query('admin::api-token').findMany({ where: { id: { $in: tokenIds } }, select: ['id', 'name'] }),
      ]);
      const clientNames = new Map(clients.map((c: any) => [c.clientId, c.name]));
      const usersById = new Map(users.map((u: any) => [u.id, u]));
      const tokenNames = new Map(tokens.map((t: any) => [t.id, t.name]));
      const orphaned = grants.filter((g: any) => !tokenNames.has(g.adminTokenId));
      for (const grant of orphaned) {
        await this.removeGrantsForAdminToken(grant.adminTokenId);
      }
      return grants.filter((g: any) => tokenNames.has(g.adminTokenId)).map((g: any) => {
        const user: any = usersById.get(g.adminUserId);
        return {
          ...g,
          subject: maskSubject(g.subject),
          clientName: clientNames.get(g.clientId) ?? g.clientId,
          userEmail: user?.email ?? null,
          userActive: Boolean(user && user.isActive === true && user.blocked !== true),
          tokenName: g.ownsAdminToken ? null : tokenNames.get(g.adminTokenId) ?? null,
        };
      });
    },

    async listClients() {
      const clients = await strapi.db.query(UID.client).findMany({
        select: ['id', 'documentId', 'name', 'clientId', 'redirectUris', 'tokenEndpointAuthMethod', 'registrationType', 'adminTokenId', 'endUserProvider', 'active', 'createdAt'],
        orderBy: { createdAt: 'desc' },
      });
      const tokenIds = clients.map((c: any) => c.adminTokenId).filter(Boolean);
      const tokens = tokenIds.length
        ? await strapi.db.query('admin::api-token').findMany({
            where: { id: { $in: tokenIds } },
            select: ['id', 'name'],
            populate: { adminUserOwner: { select: ['id', 'email'] } },
          })
        : [];
      const tokensById = new Map(tokens.map((t: any) => [t.id, t]));
      return clients.map((c: any) => {
        const token: any = c.adminTokenId ? tokensById.get(c.adminTokenId) : null;
        return {
          ...c,
          redirectUris: normalizeRedirectUris(c.redirectUris),
          endUserProvider: endUserProviderOf(c.endUserProvider),
          adminToken: c.adminTokenId
            ? token
              ? { id: token.id, name: token.name, ownerId: token.adminUserOwner?.id ?? null, ownerEmail: token.adminUserOwner?.email ?? null }
              : { id: c.adminTokenId, name: null, ownerId: null, ownerEmail: null, missing: true }
            : null,
        };
      });
    },

    /** Create a client from the admin panel. The secret is returned once and never shown again. */
    async createClient(input: {
      name: string;
      redirectUris: string[];
      confidential: boolean;
      adminTokenId?: number | null;
      endUserProvider?: EndUserProvider;
      actingUserId: number;
    }) {
      const rules = applyClientRules({
        endUserProvider: input.endUserProvider ?? 'none',
        confidential: input.confidential,
        redirectUris: input.redirectUris,
        adminTokenId: input.adminTokenId ?? null,
      });
      if (rules.adminTokenId) {
        const selectable = await this.listSelectableTokens(input.actingUserId);
        if (!selectable.some((t) => t.id === rules.adminTokenId)) {
          throw new OAuthError('invalid_request', 'You can only map an admin token you own');
        }
      }
      if (rules.endUserProvider === 'line') {
        await assertNoOtherActiveLineClient();
      }
      const clientId = generateToken(TOKEN_PREFIX.clientId, 16);
      const clientSecret = rules.confidential ? generateToken(TOKEN_PREFIX.clientSecret) : null;
      const row = await strapi.db.query(UID.client).create({
        data: {
          name: input.name.slice(0, 100),
          clientId,
          clientSecret: clientSecret ? hashToken(clientSecret) : null,
          redirectUris: rules.redirectUris,
          tokenEndpointAuthMethod: rules.confidential ? 'client_secret_post' : 'none',
          registrationType: 'manual',
          adminTokenId: rules.adminTokenId,
          endUserProvider: rules.endUserProvider,
          active: true,
        },
      });
      return { id: row.id, clientId, clientSecret };
    },

    async setClientActive(id: number, active: boolean) {
      if (active) {
        const existing = await strapi.db.query(UID.client).findOne({ where: { id }, select: ['id', 'endUserProvider'] });
        if (existing && endUserProviderOf(existing.endUserProvider) === 'line') {
          await assertNoOtherActiveLineClient(id);
        }
      }
      // Update before sweeping: a token exchange in flight re-reads the client (see exchangeIdToken).
      const client = await strapi.db.query(UID.client).update({ where: { id }, data: { active } });
      if (client && !active) {
        await this.revokeClientGrants(client.clientId);
      }
      return client;
    },

    async deleteClient(id: number) {
      const client = await strapi.db.query(UID.client).findOne({ where: { id } });
      if (!client) {
        return false;
      }
      // Turn the client off before sweeping, as setClientActive does: a token exchange still waiting
      // on LINE reads the client again after storing its grant, so it sees this or the sweep finds it.
      await strapi.db.query(UID.client).update({ where: { id }, data: { active: false } });
      await this.revokeClientGrants(client.clientId);
      await strapi.db.query(UID.code).deleteMany({ where: { clientId: client.clientId } });
      await strapi.db.query(UID.client).delete({ where: { id } });
      return true;
    },

    /** Revoke every grant a client holds. Returns how many were revoked. */
    async revokeClientGrants(clientId: string) {
      const grants = await strapi.db.query(UID.grant).findMany({ where: { clientId }, select: ['id'] });
      for (const grant of grants) {
        await this.revokeGrant(grant.id);
      }
      return grants.length;
    },

    async cleanupExpired() {
      const now = new Date().toISOString();
      const { count: codes } = await strapi.db.query(UID.code).deleteMany({ where: { expiresAt: { $lt: now } } });
      const expiredGrants = await strapi.db
        .query(UID.grant)
        .findMany({ where: { refreshExpiresAt: { $lt: now } }, select: ['id'] });
      const expiredIds = new Set(expiredGrants.map((grant: any) => grant.id));
      for (const grant of expiredGrants) {
        await this.revokeGrant(grant.id);
      }

      // Grants past the absolute session lifetime die even if their tokens were refreshed recently.
      const sessionCutoff = new Date(Date.now() - (config().maxSessionTtl ?? 90 * 24 * 60 * 60) * 1000).toISOString();
      const oldGrants = await strapi.db
        .query(UID.grant)
        .findMany({ where: { createdAt: { $lt: sessionCutoff } }, select: ['id'] });
      let oldCount = 0;
      for (const grant of oldGrants) {
        if (!expiredIds.has((grant as any).id)) {
          await this.revokeGrant((grant as any).id);
          oldCount += 1;
        }
      }

      // Self-registered clients pile up (many MCP clients register on every new connection).
      // Drop ones that were never authorized within a day: a single delete for all of them.
      const staleBefore = new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString();
      const granted = await strapi.db.query(UID.grant).findMany({ select: ['clientId'] });
      const grantedIds = [...new Set(granted.map((grant: any) => grant.clientId))];
      const staleWhere: Record<string, unknown> = { registrationType: 'dynamic', createdAt: { $lt: staleBefore } };
      if (grantedIds.length > 0) {
        staleWhere.clientId = { $notIn: grantedIds };
      }
      const { count: clients } = await strapi.db.query(UID.client).deleteMany({ where: staleWhere });

      return { codes, grants: expiredGrants.length + oldCount, clients };
    },
  };
};

export type OAuthService = ReturnType<typeof oauthService>;

export default oauthService;
