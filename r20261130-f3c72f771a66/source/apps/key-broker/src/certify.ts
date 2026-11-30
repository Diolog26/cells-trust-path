/**
 * The node's identity keys, attested for Diolog to certify (C-015, docs/plans/cells-sealed-identity.md). The node makes
 * the cell's client key for the global plane and the Guardian ingress's server key at first boot and seals them; Diolog
 * signs certificates for them only on a NitroTPM document from this node naming the SHA-256 of each key's
 * SubjectPublicKeyInfo, which `provision.ts certify` checks against the release and the company's binding.
 *
 * Anyone may ask: the answer is the two public keys' requests and a document that proves itself, so nothing in it is
 * secret, and it opens nothing. It does not depend on the origin certificate either, which DNS-01 issues through the
 * workload identity this step lets the cell publish. The TPM is asked once per pair of keys and the document kept, so
 * repeated asking costs the TPM nothing; each address is still limited.
 */
import { createHash, createPublicKey } from 'node:crypto';
import { AttestError } from './attest.ts';

/** The node's identity keys: the cell's client key, the web pods' narrower one (decision 2026-11-29-cells-web-listener), and the Guardian's server key. */
export const IDENTITY_KEYS = { globalClient: 'global-client', globalWebClient: 'global-web-client', guardian: 'guardian-server' } as const;
type Name = keyof typeof IDENTITY_KEYS;
export type IdentityInputs = Record<Name, { publicPem: string; csrPem: string }>;

/** The SHA-256 of a public key's DER SubjectPublicKeyInfo, as hex: what the document names for each key. */
export function publicKeySha256(publicPem: string): string {
  return createHash('sha256').update(createPublicKey(publicPem).export({ type: 'spki', format: 'der' })).digest('hex');
}

export function certifyUserData(cellId: string, hashes: Record<Name, string>): Buffer {
  return Buffer.from(JSON.stringify({ v: '1', cell: cellId, purpose: 'certify', globalClient: hashes.globalClient, globalWebClient: hashes.globalWebClient, guardian: hashes.guardian }));
}

/** The document's nonce: fixed by its user data, since what it proves (these keys, on this node) does not go stale. */
export function certifyNonce(userData: Buffer): Buffer {
  return createHash('sha256').update('diolog-certify-v1:').update(userData).digest();
}

export interface CertifyAnswer { v: '1'; cell: string; requests: Record<Name, string>; document: string }

export function createCertifier(config: { cellId: string; perAddressPerMinute: number }, deps: {
  /** The two keys' public halves and requests, as diolog-node-secrets left them, or undefined before it has. */
  readInputs(): IdentityInputs | undefined;
  attest(nonce: Buffer, userData: Buffer): Promise<Buffer>;
  now(): number;
}) {
  if (!/^[a-z0-9]([a-z0-9-]{0,38}[a-z0-9])?$/.test(config.cellId)) throw new Error(`${config.cellId} is not a cell id`);
  if (!(config.perAddressPerMinute >= 1)) throw new Error('the certify limit is at least one a minute');
  const byAddress = new Map<string, number[]>();
  let made: { key: string; answer: Promise<CertifyAnswer> } | undefined;
  return {
    async certify(address: string): Promise<CertifyAnswer> {
      const now = deps.now();
      const seen = (byAddress.get(address) ?? []).filter((x) => now - x < 60_000);
      if (seen.length >= config.perAddressPerMinute) throw new AttestError(429, 'too many requests from this address');
      seen.push(now);
      byAddress.set(address, seen);
      if (byAddress.size > 10_000) for (const [a, ts] of byAddress) if (!ts.some((x) => now - x < 60_000)) byAddress.delete(a);
      const inputs = deps.readInputs();
      if (!inputs) throw new AttestError(503, 'this node has not made its identity keys yet');
      const hashes = { globalClient: publicKeySha256(inputs.globalClient.publicPem), globalWebClient: publicKeySha256(inputs.globalWebClient.publicPem), guardian: publicKeySha256(inputs.guardian.publicPem) };
      const key = `${hashes.globalClient}:${hashes.globalWebClient}:${hashes.guardian}`;
      if (made?.key !== key) {
        const userData = certifyUserData(config.cellId, hashes);
        const answer = deps.attest(certifyNonce(userData), userData).then((doc) => ({
          v: '1' as const, cell: config.cellId, requests: { globalClient: inputs.globalClient.csrPem, globalWebClient: inputs.globalWebClient.csrPem, guardian: inputs.guardian.csrPem }, document: doc.toString('base64'),
        }));
        made = { key, answer };
        // A failed attestation is not kept, so the next request asks the TPM again.
        answer.catch(() => { if (made?.answer === answer) made = undefined; });
      }
      return made.answer;
    },
  };
}
