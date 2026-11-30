/**
 * The node's own ACME account for a company's own domain (C-014), as Let's Encrypt itself says it is: the account URL for
 * the key diolog-node-secrets made and sealed on this node, found with newAccount and onlyReturnExisting (RFC 8555
 * section 7.3.1), signed with that key. The broker attests this URL and the key's RFC 7638 thumbprint, so the account
 * the company's CAA record names is proved to be this key's, whatever any cluster object says.
 */
import { createHash, createPrivateKey, createPublicKey, sign, type KeyObject } from 'node:crypto';

export const LETS_ENCRYPT_DIRECTORY = 'https://acme-v02.api.letsencrypt.org/directory';
const ACCOUNT = /^https:\/\/acme-v02\.api\.letsencrypt\.org\/acme\/acct\/[0-9]{1,20}$/;

/** What the ACME server needs from the network: one request, its status, headers and body. A test passes its own server. */
export type AcmeFetch = (url: string, init: { method: 'GET' | 'HEAD' | 'POST'; body?: string }) => Promise<{ status: number; headers: Headers; text: string }>;

export const httpsAcmeFetch: AcmeFetch = async (url, init) => {
  if (!/^https:\/\/acme-v02\.api\.letsencrypt\.org\//.test(url)) throw new Error(`${url} is not Let's Encrypt's`);
  const res = await fetch(url, { method: init.method, redirect: 'error', signal: AbortSignal.timeout(10_000),
    ...(init.body ? { body: init.body, headers: { 'content-type': 'application/jose+json' } } : {}) });
  return { status: res.status, headers: res.headers, text: init.method === 'HEAD' ? '' : (await res.text()).slice(0, 65536) };
};

const b64 = (v: Buffer | string) => Buffer.from(v).toString('base64url');

/** The key's public JWK, in the member order RFC 7638 hashes for a thumbprint. */
export function acmeJwk(key: KeyObject): { crv: string; kty: string; x: string; y: string } {
  const jwk = createPublicKey(key).export({ format: 'jwk' }) as { crv?: string; kty?: string; x?: string; y?: string };
  if (jwk.kty !== 'EC' || jwk.crv !== 'P-256' || !jwk.x || !jwk.y) throw new Error('the ACME account key is not an EC P-256 key');
  return { crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y };
}

export function jwkThumbprint(key: KeyObject): string {
  return createHash('sha256').update(JSON.stringify(acmeJwk(key))).digest('base64url');
}

/**
 * The account URL Let's Encrypt holds for this key, or undefined when it holds none yet (cert-manager registers it once
 * the company-domain issuer exists). A server error throws, so the caller can say why rather than claim no account.
 */
export async function existingAcmeAccount(privateKeyPem: string, fetchAcme: AcmeFetch = httpsAcmeFetch): Promise<{ uri: string; thumbprint: string } | undefined> {
  const key = createPrivateKey(privateKeyPem);
  const dir = await fetchAcme(LETS_ENCRYPT_DIRECTORY, { method: 'GET' });
  if (dir.status !== 200) throw new Error(`Let's Encrypt's directory answered ${dir.status}`);
  const { newNonce, newAccount } = JSON.parse(dir.text) as { newNonce?: string; newAccount?: string };
  if (typeof newNonce !== 'string' || typeof newAccount !== 'string') throw new Error("Let's Encrypt's directory names no newNonce or newAccount");
  const nonceRes = await fetchAcme(newNonce, { method: 'HEAD' });
  const nonce = nonceRes.headers.get('replay-nonce');
  if (!nonce) throw new Error("Let's Encrypt gave no nonce");
  const protectedHeader = b64(JSON.stringify({ alg: 'ES256', jwk: acmeJwk(key), nonce, url: newAccount }));
  const payload = b64(JSON.stringify({ onlyReturnExisting: true }));
  const signature = sign('sha256', Buffer.from(`${protectedHeader}.${payload}`), { key, dsaEncoding: 'ieee-p1363' });
  const res = await fetchAcme(newAccount, { method: 'POST', body: JSON.stringify({ protected: protectedHeader, payload, signature: b64(signature) }) });
  if (res.status === 400 && /urn:ietf:params:acme:error:accountDoesNotExist/.test(res.text)) return undefined;
  const uri = res.headers.get('location') ?? '';
  if (res.status !== 200 || !ACCOUNT.test(uri)) throw new Error(`Let's Encrypt answered ${res.status} for the account${uri ? ` (${uri.slice(0, 80)})` : ''}`);
  return { uri, thumbprint: jwkThumbprint(key) };
}
