import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';

export const TOKEN_PREFIX = {
  accessToken: 'mcp_at_',
  refreshToken: 'mcp_rt_',
  code: 'mcp_code_',
  clientId: 'mcp_client_',
  clientSecret: 'mcp_secret_',
} as const;

export const generateToken = (prefix: string, bytes = 32) =>
  `${prefix}${randomBytes(bytes).toString('base64url')}`;

/** Codes and tokens are stored as SHA-256 hashes, never in plaintext. */
export const hashToken = (value: string) => createHash('sha256').update(value).digest('hex');

export const safeEqual = (a: string, b: string) => {
  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);
  return bufA.length === bufB.length && timingSafeEqual(bufA, bufB);
};

/** RFC 7636: BASE64URL(SHA256(code_verifier)) must equal the stored code_challenge. */
export const verifyPkce = (codeVerifier: string, codeChallenge: string) => {
  if (!/^[A-Za-z0-9\-._~]{43,128}$/.test(codeVerifier)) {
    return false;
  }
  const computed = createHash('sha256').update(codeVerifier).digest('base64url');
  return safeEqual(computed, codeChallenge);
};

/**
 * A short-lived, signed proof that a user signed in on the consent page, bound to one
 * authorization request. Lets the token picker step skip re-entering the password
 * without server-side session state. Tickets are single-use: used signatures are
 * remembered until they expire, so a captured ticket cannot approve twice.
 */
export const signConsentTicket = (secret: string, userId: number, binding: string, ttlSeconds = 600) => {
  const expiresAt = Math.floor(Date.now() / 1000) + ttlSeconds;
  // A random nonce per ticket: two sign-ins in the same second for the same request
  // must not produce the same ticket, or the second would look like a replay.
  const nonce = randomBytes(16).toString('base64url');
  const payload = `${userId}.${expiresAt}-${nonce}`;
  const signature = createHmac('sha256', secret).update(`${payload}.${binding}`).digest('base64url');
  return `${payload}.${signature}`;
};

const usedConsentTickets = new Map<string, number>();
const MAX_USED_CONSENT_TICKETS = 10_000;

const pruneUsedConsentTickets = (now: number) => {
  for (const [used, usedExpiresAt] of usedConsentTickets) {
    if (usedExpiresAt < now) {
      usedConsentTickets.delete(used);
    }
  }
};

export const verifyConsentTicket = (secret: string, ticket: string, binding: string): number | null => {
  const parts = ticket.split('.');
  if (parts.length !== 3) {
    return null;
  }
  const [userId, expiresAtAndNonce, signature] = parts;
  const expiresAt = /^\d+-([A-Za-z0-9_-]{22})$/.test(expiresAtAndNonce ?? '') ? expiresAtAndNonce.split('-', 1)[0] : '';
  if (!/^\d+$/.test(userId) || !expiresAt || !signature || Number(expiresAt) < Date.now() / 1000) {
    return null;
  }
  const expected = createHmac('sha256', secret).update(`${userId}.${expiresAtAndNonce}.${binding}`).digest('base64url');
  if (!safeEqual(signature, expected)) {
    return null;
  }
  // A spent ticket must not verify, even for `decision=refresh`: otherwise a captured
  // ticket still leaks the admin email and token list after the code was minted.
  pruneUsedConsentTickets(Date.now() / 1000);
  if (usedConsentTickets.has(signature)) {
    return null;
  }
  return Number(userId);
};

/**
 * Spend a verified ticket: at most one authorization code per ticket. The used
 * signatures are remembered (in memory, until they expire) so a captured ticket
 * cannot approve twice, even with two parallel requests.
 */
export const consumeConsentTicket = (ticket: string): boolean => {
  const parts = ticket.split('.');
  if (parts.length !== 3 || !parts[2]) {
    return false;
  }
  const match = /^(\d+)-[A-Za-z0-9_-]{22}$/.exec(parts[1] ?? '');
  const now = Date.now() / 1000;
  if (!match || Number(match[1]) < now) {
    return false;
  }
  pruneUsedConsentTickets(now);
  if (usedConsentTickets.has(parts[2]) || usedConsentTickets.size >= MAX_USED_CONSENT_TICKETS) {
    return false;
  }
  usedConsentTickets.set(parts[2], Number(match[1]));
  return true;
};
