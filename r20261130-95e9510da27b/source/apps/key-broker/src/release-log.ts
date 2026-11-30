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
import { readFileSync } from 'node:fs';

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

/**
 * RFC 9162 2.1.4.2: whether the tree of `second` leaves with root `secondRoot` extends the tree of `first` leaves with root
 * `firstRoot`, by the log's consistency proof. The admin app keeps the last checkpoint it saw and checks every newer one
 * against it this way, so the log cannot have dropped or rewritten an entry between visits (plan 2.3).
 */
export function verifyConsistency(first: number, second: number, firstRoot: Buffer, secondRoot: Buffer, proof: Buffer[]): boolean {
  if (!(Number.isSafeInteger(first) && Number.isSafeInteger(second) && first >= 1 && first <= second)) return false;
  if (first === second) return proof.length === 0 && firstRoot.equals(secondRoot);
  if (!proof.length) return false;
  let path = proof;
  // A first tree whose size is a power of two is its own leftmost subtree, so its root starts the path.
  if ((first & (first - 1)) === 0) path = [firstRoot, ...proof];
  let fn = BigInt(first - 1), sn = BigInt(second - 1);
  while ((fn & 1n) === 1n) { fn >>= 1n; sn >>= 1n; }
  let fr = path[0]!, sr = path[0]!;
  for (const c of path.slice(1)) {
    if (sn === 0n) return false;
    if ((fn & 1n) === 1n || fn === sn) {
      fr = sha256(Buffer.from([1]), c, fr);
      sr = sha256(Buffer.from([1]), c, sr);
      if ((fn & 1n) === 0n) while ((fn & 1n) === 0n && fn !== 0n) { fn >>= 1n; sn >>= 1n; }
    } else {
      sr = sha256(Buffer.from([1]), sr, c);
    }
    fn >>= 1n; sn >>= 1n;
  }
  return fr.equals(firstRoot) && sr.equals(secondRoot) && sn === 0n;
}

/** A signed note's size and root, after checking its signature by the log's key (exported for the admin app's check). */
export function readCheckpoint(note: string, rekorKey: KeyObject): { size: number; root: Buffer } {
  return checkpoint(note, rekorKey);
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

/**
 * The release statement: what the log records about a release, in one byte form (keys sorted at every level, no
 * spaces). It carries the measurements a holder checks, the commit anyone can rebuild them from, and the images by digest.
 */
export function releaseStatement(r: { id: string; pcr4: string; pcr12: string; source: string; images: Record<string, string> }): Buffer {
  const images = Object.keys(r.images).sort().map((k) => `${JSON.stringify(k)}:${JSON.stringify(r.images[k])}`).join(',');
  return Buffer.from(`{"id":${JSON.stringify(r.id)},"images":{${images}},"kind":"diolog-cell-release","pcr12":${JSON.stringify(r.pcr12)},"pcr4":${JSON.stringify(r.pcr4)},"source":${JSON.stringify(r.source)},"v":"1"}`, 'utf8');
}

export interface LogKeys { rekorKey: KeyObject; releaseKey: KeyObject }

/**
 * What the log records about a Guardian app build Diolog submitted to App Store Connect (plan 5.3, decision
 * 2026-11-30-cells-app-build-log): the build's identity, the commit and recipe it was built from, the payload digest
 * two independent builds agreed on, the JavaScript bundle's digest, the cell-key module's source digest, and the
 * SHA-256 of the IPA that was uploaded.
 */
export interface AppRelease {
  bundleId: string; version: string; build: string; commit: string; recipe: string;
  payload: string; js: string; cellKey: string; ipa: string;
}

/**
 * The app release statement, in one byte form (keys sorted, no spaces), under its own kind: a check that reads a cell
 * release can never be satisfied by an app build's entry, and the other way round, because the kind is inside the bytes
 * the signature covers. The payload digest is the one value a rebuilder without Diolog's signing key can reach — the
 * App Store's copy of the build is re-signed, so it matches neither the IPA digest nor any cdhash Diolog could log.
 */
export function appReleaseStatement(r: AppRelease): Buffer {
  const s = (v: string) => JSON.stringify(v);
  return Buffer.from(`{"build":${s(r.build)},"bundleId":${s(r.bundleId)},"cellKey":${s(r.cellKey)},"commit":${s(r.commit)},"ipa":${s(r.ipa)},"js":${s(r.js)},"kind":"diolog-app-release","payload":${s(r.payload)},"recipe":${s(r.recipe)},"v":"1","version":${s(r.version)}}`, 'utf8');
}

const APP_RELEASE_DIGESTS = ['recipe', 'payload', 'js', 'cellKey', 'ipa'] as const;

/**
 * An app release record read from a file, with every field the statement carries and nothing else: a record carrying a
 * value the statement would leave out would say less in the log than it says on disk.
 */
export function appReleaseFrom(record: unknown): AppRelease {
  if (!record || typeof record !== 'object' || Array.isArray(record)) throw new Error('an app release record is a JSON object');
  const r = record as Record<string, unknown>;
  const expected = ['bundleId', 'version', 'build', 'commit', ...APP_RELEASE_DIGESTS];
  const extra = Object.keys(r).filter((k) => !expected.includes(k));
  if (extra.length) throw new Error(`the app release record carries ${extra.join(', ')}, which the statement does not`);
  const text = (k: string, re: RegExp) => {
    const v = r[k];
    if (typeof v !== 'string' || !re.test(v)) throw new Error(`the app release record's ${k} is not ${re}`);
    return v;
  };
  const release: AppRelease = {
    bundleId: text('bundleId', /^[A-Za-z0-9][A-Za-z0-9.-]{2,}$/),
    version: text('version', /^\d+(\.\d+){0,2}$/),
    build: text('build', /^[0-9A-Za-z][0-9A-Za-z.]*$/),
    commit: text('commit', /^[0-9a-f]{40}$/),
    recipe: '', payload: '', js: '', cellKey: '', ipa: '',
  };
  for (const k of APP_RELEASE_DIGESTS) release[k] = text(k, /^[0-9a-f]{64}$/);
  return release;
}

/** The keys the image pins beside the release (usr/share/diolog): Rekor's log key and Diolog's release key. */
export function pinnedLogKeys(dir = '/usr/share/diolog'): LogKeys {
  return { rekorKey: crypto.createPublicKey(readFileSync(`${dir}/rekor-public-key.pem`)), releaseKey: crypto.createPublicKey(readFileSync(`${dir}/release-signing-key.pem`)) };
}

/**
 * Plan 2.2: every release a company's statement accepts and has not revoked carries its entry in the public log, over
 * its release statement, signed by Diolog's release key. A holder reads no statement that accepts a release the log does
 * not show, so it hands the key to no such release. A revoked release can receive nothing and needs no entry.
 */
export function checkReleaseEntries(releases: ReadonlyArray<{ id: string; pcr4: string; pcr12: string; revoked?: boolean; source?: unknown; images?: unknown; log?: unknown }>,
  keys: LogKeys, what: string): void {
  for (const r of releases) {
    if (r.revoked) continue;
    const images = r.images as Record<string, unknown> | undefined;
    if (typeof r.source !== 'string' || !/^[0-9a-f]{40}$/.test(r.source) || !images || typeof images !== 'object' || Array.isArray(images)
      || !Object.keys(images).length || !Object.values(images).every((v) => typeof v === 'string') || !r.log || typeof r.log !== 'object') {
      throw new Error(`${what} accepts release ${r.id} without its source, images and entry in the public log`);
    }
    try {
      verifyReleaseEntry(r.log as RekorEntry, releaseStatement({ id: r.id, pcr4: r.pcr4, pcr12: r.pcr12, source: r.source, images: images as Record<string, string> }), keys.rekorKey, keys.releaseKey);
    } catch (error) {
      throw new Error(`${what} accepts release ${r.id}, whose entry in the public log does not verify: ${(error as Error).message}`);
    }
  }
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
