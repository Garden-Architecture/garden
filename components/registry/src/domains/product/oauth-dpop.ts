import { createPrivateKey, createPublicKey, generateKeyPairSync, webcrypto } from 'node:crypto';
import { constants as fsConstants } from 'node:fs';
import { open } from 'node:fs/promises';
import { isAbsolute } from 'node:path';
import * as oauth from 'oauth4webapi';

// Private local files are participant infrastructure, not Garden authority.
async function privateFile(path: string, max: number): Promise<Buffer> {
  if (!isAbsolute(path)) throw new Error('Credential file path must be absolute');
  const handle = await open(path, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW);
  try {
    const info = await handle.stat();
    if (!info.isFile() || (info.mode & 0o077) !== 0 || (typeof process.getuid === 'function' && info.uid !== process.getuid()) || info.size < 1 || info.size > max) throw new Error('Credential file is unavailable or not private');
    const contents = await handle.readFile();
    if (contents.length < 1 || contents.length > max) throw new Error('Credential file changed or is too large');
    return contents;
  } finally { await handle.close(); }
}

export async function createDPoPKey(path: string): Promise<void> {
  if (!isAbsolute(path)) throw new Error('Key path must be absolute');
  const keys = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const pem = keys.privateKey.export({ type: 'pkcs8', format: 'pem' });
  const handle = await open(path, 'wx', 0o600);
  try { await handle.writeFile(pem); await handle.sync(); } finally { await handle.close(); }
}

function endpoint(raw: string): { url: URL; insecure: boolean } {
  const url = new URL(raw);
  const loopback = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
  if (url.username || url.password || url.hash || (url.protocol !== 'https:' && !(url.protocol === 'http:' && loopback))) throw new Error('OAuth endpoint must use HTTPS or synthetic loopback HTTP');
  return { url, insecure: url.protocol === 'http:' };
}

export interface OAuthDPoPConfig { issuer: string; clientId: string; clientSecretFile: string; keyFile: string; scope: string; allowSyntheticLoopback?: boolean }

// An explicit authorization-server denial differs from an unavailable issuer.
// Do not include provider error descriptions or credentials in this error.
class OAuthAccessDenied extends Error {}

function nonceChallenge(error: unknown, statuses: number[]): boolean {
  if (!oauth.isDPoPNonceError(error) || !(error instanceof oauth.WWWAuthenticateChallengeError || error instanceof oauth.ResponseBodyError) || !statuses.includes(error.status)) return false;
  const nonce = error.response.headers.get('DPoP-Nonce');
  return nonce !== null && /^[\x21-\x7e]{1,512}$/.test(nonce);
}

// An unverified JWT claim may only delay a request, never grant authority.
// Limit the delay so a faulty issuer cannot stall a participant indefinitely.
async function waitUntilTokenValidity(token: string): Promise<number | undefined> {
  const parts = token.split('.');
  if (parts.length !== 3) return undefined; // The Ledger still rejects unsupported tokens.
  if (parts[1]!.length > 12000) throw new Error('Invalid token timing');
  let payload: unknown;
  try { payload = JSON.parse(Buffer.from(parts[1]!, 'base64url').toString('utf8')); } catch { throw new Error('Invalid token timing'); }
  if (typeof payload !== 'object' || payload === null) throw new Error('Invalid token timing');
  if ('nbf' in payload) {
    const nbf = payload.nbf;
    if (typeof nbf !== 'number' || !Number.isFinite(nbf)) throw new Error('Invalid token timing');
    const delay = Math.ceil(nbf * 1000 - Date.now());
    if (delay > 5000) throw new Error('Issuer clock is too far ahead');
    if (delay > 0) await new Promise<void>((resolve) => setTimeout(resolve, delay + 10));
  }
  if ('exp' in payload) {
    if (typeof payload.exp !== 'number' || !Number.isFinite(payload.exp) || payload.exp * 1000 <= Date.now()) throw new Error('Expired token');
    return payload.exp * 1000;
  }
  return undefined;
}

// Client credentials are short-lived and retained only in this process. The
// Ledger independently verifies identity, current authority and each effect.
export class OAuthDPoPClient {
  private token?: { value: string; expires: number };
  private pending?: Promise<string>;
  private constructor(private readonly as: oauth.AuthorizationServer, private readonly client: oauth.Client, private readonly secretFile: string, private readonly dpop: oauth.DPoPHandle, private readonly scope: string, private readonly insecureIssuer: boolean) {}

  static async create(config: OAuthDPoPConfig): Promise<OAuthDPoPClient> {
    if (!config.clientId || !config.scope) throw new Error('OAuth client and scope required');
    const issuer = endpoint(config.issuer);
    if (issuer.insecure && !config.allowSyntheticLoopback) throw new Error('Insecure issuer is limited to explicitly enabled synthetic loopback');
    const key = createPrivateKey(await privateFile(config.keyFile, 8192));
    if (key.asymmetricKeyType !== 'ec' || key.asymmetricKeyDetails?.namedCurve !== 'prime256v1') throw new Error('A P-256 DPoP key is required');
    const privateKey = await webcrypto.subtle.importKey('pkcs8', key.export({ format: 'der', type: 'pkcs8' }), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
    const publicKey = await webcrypto.subtle.importKey('spki', createPublicKey(key).export({ format: 'der', type: 'spki' }), { name: 'ECDSA', namedCurve: 'P-256' }, true, ['verify']);
    const secret = (await privateFile(config.clientSecretFile, 8192)).toString('utf8').trim();
    if (!secret || /[\r\n]/.test(secret)) throw new Error('OAuth client secret unavailable');
    const discovery = await oauth.discoveryRequest(issuer.url, { [oauth.allowInsecureRequests]: issuer.insecure, signal: AbortSignal.timeout(10000) });
    const as = await oauth.processDiscoveryResponse(issuer.url, discovery);
    if (!as.token_endpoint) throw new Error('OAuth token endpoint unavailable');
    const tokenEndpoint = endpoint(as.token_endpoint);
    if (tokenEndpoint.insecure && (!issuer.insecure || !config.allowSyntheticLoopback)) throw new Error('Insecure OAuth token endpoint denied');
    const client: oauth.Client = { client_id: config.clientId };
    const dpop = oauth.DPoP(client, { privateKey, publicKey });
    return new OAuthDPoPClient(as, client, config.clientSecretFile, dpop, config.scope, issuer.insecure);
  }

  private async acquire(): Promise<string> {
    for (let attempt = 0; attempt < 2; attempt++) {
      try {
        const secret = (await privateFile(this.secretFile, 8192)).toString('utf8').trim();
        if (!secret || /[\r\n]/.test(secret)) throw new Error('OAuth client secret unavailable');
        const response = await oauth.clientCredentialsGrantRequest(this.as, this.client, oauth.ClientSecretBasic(secret), { scope: this.scope }, { DPoP: this.dpop, [oauth.allowInsecureRequests]: this.insecureIssuer, signal: AbortSignal.timeout(10000) });
        const result = await oauth.processClientCredentialsResponse(this.as, this.client, response);
        if (result.token_type !== 'dpop' || !result.access_token || result.access_token.length > 16384) throw new Error('Sender-constrained token required');
        const tokenExpiry = await waitUntilTokenValidity(result.access_token);
        const seconds = Math.max(0, Math.min(result.expires_in ?? 0, 300) - 10);
        this.token = { value: result.access_token, expires: Math.min(Date.now() + seconds * 1000, tokenExpiry === undefined ? Infinity : tokenExpiry - 10000) };
        return result.access_token;
      } catch (error) {
        if (attempt === 0 && nonceChallenge(error, [400, 401])) continue;
        if (error instanceof oauth.ResponseBodyError && [400, 401, 403].includes(error.status) && ['invalid_client', 'unauthorized_client', 'invalid_grant', 'invalid_scope', 'access_denied'].includes(error.error)) throw new OAuthAccessDenied('OAuth access denied');
        if (error instanceof oauth.WWWAuthenticateChallengeError && [401, 403].includes(error.status) && !oauth.isDPoPNonceError(error)) throw new OAuthAccessDenied('OAuth access denied');
        throw new Error('OAuth token acquisition failed');
      }
    }
    throw new Error('OAuth token acquisition failed');
  }

  async request(url: string, init: RequestInit): Promise<Response> {
    const target = endpoint(url);
    if (target.insecure && !this.insecureIssuer) throw new Error('Insecure Ledger endpoint denied');
    if (!this.token || this.token.expires <= Date.now()) {
      this.pending ??= this.acquire().finally(() => { this.pending = undefined; });
      try { await this.pending; }
      catch (error) { if (error instanceof OAuthAccessDenied) return new Response(null, { status: 401 }); throw error; }
    }
    const token = this.token?.value;
    if (!token) throw new Error('OAuth token unavailable');
    for (let attempt = 0; attempt < 2; attempt++) {
      try {
        const response = await oauth.protectedResourceRequest(token, init.method ?? 'GET', target.url, new Headers(init.headers), init.body as string | Uint8Array | undefined, { DPoP: this.dpop, [oauth.allowInsecureRequests]: target.insecure, signal: init.signal ?? AbortSignal.timeout(10000) });
        return response;
      } catch (error) {
        // Only the Ledger's pre-effect 401 nonce challenge is safe to retry.
        if (attempt === 0 && nonceChallenge(error, [401])) continue;
        if (error instanceof oauth.WWWAuthenticateChallengeError && (error.status === 401 || error.status === 403)) return error.response;
        throw new Error('Authenticated Ledger request failed');
      }
    }
    throw new Error('Authenticated Ledger request failed');
  }
}
