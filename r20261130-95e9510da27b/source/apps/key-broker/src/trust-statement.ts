/**
 * The company's trust statement for a cell that holds its own key (docs/plans/cells-master-key.md 1.1, 1.3, 1.6): the
 * releases the company accepted, and the key check of its master key, signed by the company's settings key. That key's
 * public half is in the node's binding, which PCR15 measures, so a statement Diolog wrote, or one altered on the node,
 * does not verify. The broker reads nothing else to decide which nodes may receive the key, or what key it may accept.
 *
 * The file is `{ "statement": <base64 of the statement's JSON>, "signature": <base64 ECDSA P-384 over SHA-384, DER> }`.
 * A statement carries a sequence; a holder refuses one older than the newest it has accepted, so a replayed list cannot
 * bring back a release the company has since revoked while the holder runs. Freshness across restarts comes from the
 * public release log (plan section 2).
 */
import crypto, { type KeyObject } from 'node:crypto';
import type { AcceptedRelease } from './handoff.ts';
import type { ChainSettings } from './trust-chain.ts';

export interface TrustStatement {
  cell: string;
  sequence: number;
  signedAt: string;
  masterKeyCheck: string;
  releases: AcceptedRelease[];
  /** A v2 chain's carried values (trust-chain.ts); absent on a v1 statement. */
  settings?: ChainSettings;
}

const PCR = /^[0-9a-f]{96}$/;

/** The statement, verified against the company's settings key and checked for this cell; throws on anything else. */
export function verifyTrustStatement(fileJson: string, companyKey: KeyObject, cellId: string): TrustStatement {
  let outer: { statement?: unknown; signature?: unknown };
  try {
    outer = JSON.parse(fileJson) as typeof outer;
  } catch {
    throw new Error('the trust statement is not JSON');
  }
  if (typeof outer.statement !== 'string' || typeof outer.signature !== 'string') throw new Error('the trust statement has no statement or signature');
  const bytes = Buffer.from(outer.statement, 'base64');
  if (!crypto.verify('sha384', bytes, companyKey, Buffer.from(outer.signature, 'base64'))) throw new Error("the trust statement is not signed by the company's settings key");
  let s: TrustStatement;
  try {
    s = JSON.parse(bytes.toString('utf8')) as TrustStatement;
  } catch {
    throw new Error("the trust statement's body is not JSON");
  }
  if (s.cell !== cellId) throw new Error(`the trust statement is for ${String(s.cell)}, not ${cellId}`);
  if (!Number.isSafeInteger(s.sequence) || s.sequence < 1) throw new Error("the trust statement's sequence is not a positive integer");
  if (typeof s.signedAt !== 'string' || Number.isNaN(Date.parse(s.signedAt))) throw new Error("the trust statement's signedAt is not a time");
  if (typeof s.masterKeyCheck !== 'string' || !/^[0-9a-f]{64}$/.test(s.masterKeyCheck)) throw new Error("the trust statement's masterKeyCheck is not a SHA-256");
  if (!Array.isArray(s.releases) || !s.releases.length || !s.releases.every((r) => r && typeof r.id === 'string' && /^[a-z0-9][a-z0-9.-]{0,63}$/.test(r.id)
    && PCR.test(r.pcr4) && PCR.test(r.pcr12) && Number.isSafeInteger(r.sequence) && (r.revoked === undefined || typeof r.revoked === 'boolean'))) {
    throw new Error("the trust statement's releases are not a list of accepted releases");
  }
  if (new Set(s.releases.map((r) => r.id)).size !== s.releases.length) throw new Error('the trust statement names a release twice');
  return s;
}

/**
 * Reads and verifies the statement on each call, and refuses one older than the floor: the newest already accepted, or
 * the floor a holder handed over with the key (docs/decisions/2026-11-30-cells-trust-freshness.html), which `raise`
 * moves up. A statement at the floor's sequence must be the very statement the floor names.
 */
export function trustStatementReader(read: () => string, companyKey: KeyObject, cellId: string) {
  return statementReader(read, (file) => ({ ...verifyTrustStatement(file, companyKey, cellId), digest: statementDigest(file) }));
}

/**
 * The floor-keeping reader over any verifier that returns the statement and its digest (v1 here, v2 trust-chain.ts).
 * When the verifier also returns the chain's digests, a newer chain must contain the accepted statement at the floor's
 * sequence: a chain that forks below the floor (a removed admin signing from before their removal) is refused, however
 * long it is.
 */
export function statementReader(read: () => string, verify: (file: string) => TrustStatement & { digest: string; chain?: string[] }) {
  let floor = { sequence: 0, digest: '' };
  const reader = (): TrustStatement & { digest: string } => {
    const { digest, chain, ...s } = verify(read());
    if (chain && floor.sequence && floor.digest && chain[floor.sequence - 1] !== floor.digest) {
      throw new Error(`the trust chain does not extend the one already accepted at sequence ${floor.sequence}`);
    }
    if (s.sequence < floor.sequence) throw new Error(`the trust statement is sequence ${s.sequence}, older than ${floor.sequence} already accepted`);
    if (s.sequence === floor.sequence && floor.digest && digest !== floor.digest) throw new Error(`the trust statement at sequence ${s.sequence} is not the one already accepted`);
    floor = { sequence: s.sequence, digest };
    return { ...s, digest };
  };
  return Object.assign(reader, {
    floor: () => ({ ...floor }),
    raise(to: { sequence: number; digest: string }) {
      if (to.sequence > floor.sequence) floor = { ...to };
    },
  });
}

/** The SHA-256 of a trust statement's signed bytes, which names it in a floor. */
export function statementDigest(fileJson: string): string {
  const outer = JSON.parse(fileJson) as { statement: string };
  return crypto.createHash('sha256').update(Buffer.from(outer.statement, 'base64')).digest('hex');
}
