/**
 * Each release's entry in Sigstore's public log (docs/plans/cells-master-key.md 2.1): the release statement, its exact
 * bytes signed by Diolog's release key, entered in Rekor v1 as a hashedrekord, so anyone can see every release a
 * company's cell could ever receive. Holders, the acceptor and the admin app refuse a release whose entry does not
 * verify (apps/key-broker/src/release-log.ts, the one verifier, which this checks Rekor's answer with).
 *
 * Nothing is written to the public log unless the caller asks for it by name (`publish-release.ts log <file> --publish`):
 * an entry there is permanent and public. Without it the proposal is printed and nothing leaves the machine.
 */
import { createHash, createPublicKey, type KeyObject } from 'node:crypto';
import type { FeedRelease } from './feed.ts';
import { verifyReleaseEntry, type RekorEntry } from '../../../../key-broker/src/release-log.ts';

export const REKOR_URL = 'https://rekor.sigstore.dev';

/**
 * The release statement: what the log records about a release, in one byte form (keys sorted at every level, no
 * spaces). It carries the measurements a holder checks, the commit anyone can rebuild them from, and the images by digest.
 */
export function releaseStatement(r: Pick<FeedRelease, 'id' | 'pcr4' | 'pcr12' | 'source' | 'images'>): Buffer {
  const images = Object.keys(r.images).sort().map((k) => `${JSON.stringify(k)}:${JSON.stringify(r.images[k])}`).join(',');
  return Buffer.from(`{"id":${JSON.stringify(r.id)},"images":{${images}},"kind":"diolog-cell-release","pcr12":${JSON.stringify(r.pcr12)},"pcr4":${JSON.stringify(r.pcr4)},"source":${JSON.stringify(r.source)},"v":"1"}`, 'utf8');
}

/** Rekor v1's request body for a hashedrekord over the statement, with Diolog's signature and release public key. */
export function hashedrekordProposal(statement: Buffer, signatureDerB64: string, releaseKeyPem: string) {
  const key = createPublicKey(releaseKeyPem);
  if (key.asymmetricKeyType !== 'ec') throw new Error('the release key is not an EC key');
  return {
    apiVersion: '0.0.1',
    kind: 'hashedrekord',
    spec: {
      signature: { content: signatureDerB64, publicKey: { content: Buffer.from(key.export({ type: 'spki', format: 'pem' }).toString()).toString('base64') } },
      data: { hash: { algorithm: 'sha256', value: createHash('sha256').update(statement).digest('hex') } },
    },
  };
}

/**
 * Enters the proposal in Rekor and returns the entry only once it verifies against Rekor's pinned key and Diolog's
 * release key, so a feed never carries an entry a holder would refuse. A 409 (already logged) fetches the existing one.
 */
export async function enterInRekor(proposal: ReturnType<typeof hashedrekordProposal>, statement: Buffer, rekorKey: KeyObject, releaseKey: KeyObject,
  fetchFn: typeof fetch = fetch, url = REKOR_URL): Promise<RekorEntry> {
  let res = await fetchFn(`${url}/api/v1/log/entries`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(proposal) });
  if (res.status === 409) {
    const where = res.headers.get('location');
    if (!where) throw new Error('Rekor says the entry exists but gives no location');
    res = await fetchFn(new URL(where, url).toString());
  }
  if (!res.ok) throw new Error(`Rekor answered ${res.status}: ${(await res.text()).slice(0, 300)}`);
  const entries = (await res.json()) as Record<string, RekorEntry>;
  const entry = Object.values(entries)[0];
  if (!entry) throw new Error('Rekor answered with no entry');
  verifyReleaseEntry(entry, statement, rekorKey, releaseKey);
  return entry;
}
