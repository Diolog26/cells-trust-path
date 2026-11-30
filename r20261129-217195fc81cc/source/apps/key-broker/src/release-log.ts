/**
 * The public release log (docs/plans/cells-master-key.md section 2): each release's statement is entered in Sigstore's
 * public transparency log (Rekor v1, rekor.sigstore.dev), and a holder, the acceptor and the admin app refuse a release
 * that is not there. This checks one log entry offline, with Rekor's public key pinned:
 *
 * - the signed entry timestamp: Rekor's ECDSA P-256 signature over the canonical JSON of the entry's body, time, log id
 *   and index, which says Rekor took this entry into its log at that time;
 * - the inclusion proof (RFC 6962 / RFC 9162 2.1.3.2): the entry's leaf hash, with the proof's hashes, reaches the
 *   proof's root at its tree size;
 * - the checkpoint: a signed note by the same key naming that root and size, so the proof is against a tree Rekor
 *   published;
 * - and, for a release, that the entry is a hashedrekord over the release statement's SHA-256, signed by Diolog's
 *   pinned release key.
 *
 * Whether the log has only grown between two checkpoints (consistency proofs) is the admin app's check (plan 2.3).
 */
import crypto, { type KeyObject } from 'node:crypto';

export interface RekorEntry {
  body: string;
  integratedTime: number;
  logID: string;
  logIndex: number;
  verification: {
    signedEntryTimestamp: string;
    inclusionProof: { logIndex: number; rootHash: string; treeSize: number; hashes: string[]; checkpoint: string };
  };
}

const sha256 = (...parts: Buffer[]) => crypto.createHash('sha256').update(Buffer.concat(parts)).digest();

/** RFC 9162 2.1.3.2: the root a leaf and its audit path reach. */
export function rootFromInclusionProof(index: number, treeSize: number, leaf: Buffer, path: Buffer[]): Buffer {
  if (!(Number.isSafeInteger(index) && Number.isSafeInteger(treeSize) && index >= 0 && index < treeSize)) throw new Error('the proof\'s index is not inside its tree');
  let fn = BigInt(index), sn = BigInt(treeSize - 1), r = sha256(Buffer.from([0]), leaf);
  for (const p of path) {
    if (sn === 0n) throw new Error('the proof is longer than its tree');
    if ((fn & 1n) === 1n || fn === sn) {
      r = sha256(Buffer.from([1]), p, r);
      if ((fn & 1n) === 0n) while ((fn & 1n) === 0n && fn !== 0n) { fn >>= 1n; sn >>= 1n; }
    } else {
      r = sha256(Buffer.from([1]), r, p);
    }
    fn >>= 1n; sn >>= 1n;
  }
  if (sn !== 0n) throw new Error('the proof is shorter than its tree');
  return r;
}

/** A signed note's root and size, after checking its signature by the log's key. */
function checkpoint(note: string, rekorKey: KeyObject): { size: number; root: Buffer } {
  const split = note.indexOf('\n\n');
  if (split < 0) throw new Error('the checkpoint is not a signed note');
  const text = note.slice(0, split + 1);
  const lines = text.split('\n');
  if (lines.length < 4 || !/^\d+$/.test(lines[1]!)) throw new Error('the checkpoint does not name a size and a root');
  const sigs = note.slice(split + 2).split('\n').filter(Boolean);
  const origin = lines[0]!;
  const ok = sigs.some((line) => {
    const m = /^— (\S+) ([A-Za-z0-9+/=]+)$/.exec(line);
    if (!m || !origin.startsWith(m[1]!)) return false;
    const raw = Buffer.from(m[2]!, 'base64');
    return raw.length > 4 && crypto.verify('sha256', Buffer.from(text, 'utf8'), rekorKey, raw.subarray(4));
  });
  if (!ok) throw new Error("the checkpoint is not signed by the log's key");
  return { size: Number(lines[1]), root: Buffer.from(lines[2]!, 'base64') };
}

/** Canonical JSON (RFC 8785 for these four fields): keys sorted, no whitespace. */
function canonical(o: Record<string, unknown>): Buffer {
  return Buffer.from(JSON.stringify(Object.fromEntries(Object.keys(o).sort().map((k) => [k, o[k]]))), 'utf8');
}

/** The entry checked against Rekor's pinned key; returns its body's JSON. Throws on anything else. */
export function verifyRekorEntry(entry: RekorEntry, rekorKey: KeyObject): Record<string, any> {
  const set = canonical({ body: entry.body, integratedTime: entry.integratedTime, logID: entry.logID, logIndex: entry.logIndex });
  if (!crypto.verify('sha256', set, rekorKey, Buffer.from(entry.verification.signedEntryTimestamp, 'base64'))) throw new Error("the entry's signed timestamp is not Rekor's");
  const proof = entry.verification.inclusionProof;
  const body = Buffer.from(entry.body, 'base64');
  const root = rootFromInclusionProof(proof.logIndex, proof.treeSize, body, proof.hashes.map((h) => Buffer.from(h, 'hex')));
  if (!root.equals(Buffer.from(proof.rootHash, 'hex'))) throw new Error('the inclusion proof does not reach its root');
  const cp = checkpoint(proof.checkpoint, rekorKey);
  if (cp.size !== proof.treeSize || !cp.root.equals(root)) throw new Error("the checkpoint does not name the proof's root and size");
  return JSON.parse(body.toString('utf8')) as Record<string, any>;
}

/** A release's log entry: in the log, and a hashedrekord over this statement signed by Diolog's release key. */
export function verifyReleaseEntry(entry: RekorEntry, statement: Buffer, rekorKey: KeyObject, releaseKey: KeyObject): { logIndex: number; integratedTime: number } {
  const body = verifyRekorEntry(entry, rekorKey);
  if (body.kind !== 'hashedrekord') throw new Error('the entry is not a hashedrekord');
  const hash = body.spec?.data?.hash;
  if (hash?.algorithm !== 'sha256' || hash.value !== sha256(statement).toString('hex')) throw new Error("the entry is not over this release's statement");
  const pem = Buffer.from(String(body.spec?.signature?.publicKey?.content ?? ''), 'base64').toString('utf8');
  let signer: KeyObject;
  try {
    signer = crypto.createPublicKey(pem);
  } catch {
    throw new Error('the entry names no public key');
  }
  const der = (k: KeyObject) => k.export({ type: 'spki', format: 'der' });
  if (!der(signer).equals(der(releaseKey))) throw new Error("the entry is not signed by Diolog's release key");
  if (!crypto.verify('sha256', statement, releaseKey, Buffer.from(String(body.spec?.signature?.content ?? ''), 'base64'))) throw new Error("the release key's signature over the statement does not verify");
  return { logIndex: entry.logIndex, integratedTime: entry.integratedTime };
}
