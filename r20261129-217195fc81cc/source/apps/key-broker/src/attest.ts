/**
 * The origin's answer to its company's acceptor (decision 2026-11-28-cells-trust-bootstrap, next step 4): a fresh
 * NitroTPM attestation document over the acceptor's nonce, whose user data names the cell and the SHA-256 of the
 * origin certificate's public key. The broker serves it over TLS with that same certificate, on the node's own address
 * rather than through CloudFront, so the acceptor can compare the key it was shown with the key the TPM's document
 * names, and the document's PCRs with the releases it accepted.
 *
 * Nothing secret is in the answer: the PCRs are a release's published measurements, and the document opens nothing.
 * But the TPM makes only so many documents, so only the company's acceptor may ask: each request carries the time and
 * an ECDSA P-384 signature by the company's settings key over the cell, the nonce and that time. The node knows that
 * key from its binding, which PCR15 measures. A request that is not signed, is more than five minutes off or repeats
 * a nonce is refused before it takes one of the few slots a minute; unsigned traffic is limited per address on its own,
 * so it can neither reach the TPM nor crowd the acceptor out.
 */
import { createHash, createPublicKey, verify, X509Certificate, type KeyObject } from 'node:crypto';

export interface AttestDeps {
  /** `nitro-tpm-attest --nonce <n> --user-data <u>`: a signed document over both. */
  attest(nonce: Buffer, userData: Buffer): Promise<Buffer>;
  /** The node's own ACME account, as Let's Encrypt says it is for the sealed key (acme-account.ts), once registered. */
  acmeAccount?(): Promise<{ uri: string; thumbprint: string } | undefined>;
  now(): number;
}

export class AttestError extends Error {
  constructor(readonly status: number, message: string) {
    super(message);
    this.name = 'AttestError';
  }
}

/** Let's Encrypt's account URL for the key this node made (cert-manager's company-domain issuer status, C-014). */
export const ACME_ACCOUNT = /^https:\/\/acme-v02\.api\.letsencrypt\.org\/acme\/acct\/[0-9]{1,20}$/;

/**
 * The user data the document carries: the cell, the served certificate's key, and, once cert-manager has registered
 * the node's own ACME account for a company's own domain, that account's URL, which the company's CAA record must name.
 */
export function originUserData(cellId: string, originSpkiSha256: string, acmeAccount?: { uri: string; thumbprint: string }): Buffer {
  const acme = acmeAccount && ACME_ACCOUNT.test(acmeAccount.uri) && /^[A-Za-z0-9_-]{43}$/.test(acmeAccount.thumbprint) ? { acme: acmeAccount.uri, acmeKey: acmeAccount.thumbprint } : {};
  return Buffer.from(JSON.stringify({ v: '1', cell: cellId, origin: originSpkiSha256, ...acme }));
}

/** What the acceptor signs for each request (acceptor.cjs probe). */
export function requestMessage(cellId: string, nonceHex: string, t: number): Buffer {
  return Buffer.from(`diolog-attest-request-v1:${cellId}:${nonceHex}:${t}`);
}

/** The company's settings key from the node's binding (/run/diolog/binding.json): base64 DER SubjectPublicKeyInfo. */
export function requestKeyFromBinding(bindingJson: string, cellId: string): KeyObject {
  const b = (JSON.parse(bindingJson) as { binding?: { cell?: string; settingsPublicKey?: string } }).binding;
  if (!b || b.cell !== cellId || !b.settingsPublicKey) throw new Error(`the node's binding is not cell ${cellId}'s, or names no settings key`);
  const key = createPublicKey({ key: Buffer.from(b.settingsPublicKey, 'base64'), format: 'der', type: 'spki' });
  if (key.asymmetricKeyDetails?.namedCurve !== 'secp384r1') throw new Error("the binding's settings key is not P-384");
  return key;
}

/** SHA-256 of a certificate's SubjectPublicKeyInfo (DER), as hex. */
export function spkiSha256(certDer: Buffer): string {
  return createHash('sha256').update(new X509Certificate(certDer).publicKey.export({ type: 'spki', format: 'der' })).digest('hex');
}

/**
 * The origin certificate a connection was served, or undefined when it was the throwaway one the broker serves until
 * the origin certificate is issued (C-015): the origin attestation names the certificate served, so never that one.
 */
export function servedOrigin(served: Buffer | undefined, bootstrapDer: Buffer | undefined): Buffer | undefined {
  return served?.length && !(bootstrapDer && served.equals(bootstrapDer)) ? served : undefined;
}

/**
 * A request target's path and query, or undefined when it does not parse (`http://[` does not): read inside the
 * handler's own error handling, since an exception thrown by the async handler would end the process.
 */
export function requestTarget(raw: string | undefined): URL | undefined {
  try {
    return new URL(raw ?? '/', 'https://origin');
  } catch {
    return undefined;
  }
}

const SKEW_MS = 5 * 60_000;

export function createAttestor(config: { cellId: string; perMinute: number; perAddressPerMinute: number; requestKey: KeyObject }, deps: AttestDeps) {
  if (!/^[a-z0-9]([a-z0-9-]{0,38}[a-z0-9])?$/.test(config.cellId)) throw new Error(`${config.cellId} is not a cell id`);
  if (!(config.perMinute >= 1) || !(config.perAddressPerMinute >= 1)) throw new Error('the attestation limits are at least one a minute');
  let signed: number[] = [];
  const byAddress = new Map<string, number[]>();
  const nonces = new Map<string, number>();
  return {
    /**
     * The answer to `GET /attest?nonce=<64 hex>&t=<ms>&sig=<base64url DER>`, naming the certificate this very
     * connection was served (TLSSocket.getCertificate().raw), so a rotation between the handshake and the document
     * cannot split them.
     */
    async attest(q: { nonce: string | null; t: string | null; sig: string | null }, servedCertDer: Buffer | undefined, address: string): Promise<Buffer> {
      const now = deps.now();
      const seen = (byAddress.get(address) ?? []).filter((x) => now - x < 60_000);
      if (seen.length >= config.perAddressPerMinute) throw new AttestError(429, 'too many requests from this address');
      seen.push(now);
      byAddress.set(address, seen);
      if (byAddress.size > 10_000) for (const [a, ts] of byAddress) if (!ts.some((x) => now - x < 60_000)) byAddress.delete(a);
      const nonceHex = q.nonce;
      if (!nonceHex || !/^[0-9a-f]{64}$/.test(nonceHex)) throw new AttestError(400, 'nonce is 64 lowercase hex digits');
      if (!q.t || !/^\d{13}$/.test(q.t) || !q.sig || !/^[A-Za-z0-9_-]{80,140}$/.test(q.sig)) throw new AttestError(401, "the request is not signed by the company's settings key");
      const t = Number(q.t);
      if (Math.abs(now - t) > SKEW_MS) throw new AttestError(401, 'the request was not signed in the last five minutes');
      if (!verify('sha384', requestMessage(config.cellId, nonceHex, t), config.requestKey, Buffer.from(q.sig, 'base64url'))) {
        throw new AttestError(401, "the request is not signed by the company's settings key");
      }
      for (const [n, at] of nonces) if (now - at > 2 * SKEW_MS) nonces.delete(n);
      if (nonces.has(nonceHex)) throw new AttestError(409, 'that nonce was already answered');
      nonces.set(nonceHex, now);
      signed = signed.filter((x) => now - x < 60_000);
      if (signed.length >= config.perMinute) throw new AttestError(429, `${config.perMinute} attestations this minute already`);
      signed.push(now);
      if (!servedCertDer?.length) throw new AttestError(503, 'no origin certificate was served on this connection');
      return deps.attest(Buffer.from(nonceHex, 'hex'), originUserData(config.cellId, spkiSha256(servedCertDer), await deps.acmeAccount?.()));
    },
  };
}

/** nitro-tpm-attest exits 75 when the TPM is briefly busy with another request (its README): worth a few retries. */
export async function retryTempFail<T>(f: () => Promise<T>, attempts = 5, wait = (ms: number) => new Promise((r) => setTimeout(r, ms))): Promise<T> {
  for (let i = 1; ; i++) {
    try {
      return await f();
    } catch (error) {
      if (i >= attempts || !/ exited 75\b/.test(error instanceof Error ? error.message : String(error))) throw error;
      await wait(1000);
    }
  }
}
