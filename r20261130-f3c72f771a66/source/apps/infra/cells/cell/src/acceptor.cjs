/**
 * The release acceptor, installed in a company's own AWS account by its Diolog onboarding template
 * (company-template.ts; decision 2026-11-28-cells-release-acceptance). It decides which of Diolog's releases may decrypt
 * the company's content key, and it is the only thing besides the company's own administrators that may change that
 * key's policy.
 *
 * Once a day it reads Diolog's release feed and checks the feed's cosign signature against the public key the template
 * pinned, and that each release it might accept is in Sigstore's public log: its entry there, over that release's own
 * statement, signed by the same release key, checked against Rekor's key the template pinned too (plan 2.2, decision
 * 2026-11-30-cells-sigstore-log). A release that is not in the log is never accepted, however long it waits. The first
 * time it sees a release it records when, in the company's own table (so Diolog cannot backdate one),
 * and emails the company's administrators from the company's own topic, with signed links to veto it or accept it now.
 * In `delayed` mode a release is accepted once the company's delay has passed without a veto; in `explicit` mode only
 * an administrator's "accept now" admits it. Accepting adds one key-policy statement allowing Diolog's cell node to
 * decrypt only when its NitroTPM attestation reports that release's PCR4 and PCR12 and the company's own PCR15, and keeps
 * the two newest accepted releases so a rollback still decrypts. A release the feed revokes loses its statement. Nothing
 * here can widen access beyond a measured release on a node bound to this company.
 *
 * PCR15 is the company's binding (decision 2026-11-28-cells-trust-bootstrap): at install the acceptor writes the
 * binding itself, from the company's own stack (its account, cell, content key, settings-signing key and identity
 * provider, decision 2026-11-28-cells-signin), signs it with the company's settings key, and computes the PCR15 a node
 * holds once its diolog-node-bind has extended that binding. It never takes PCR15 from Diolog's feed, so a node bound to
 * anything else does not get the key.
 *
 * CommonJS with no dependencies beyond the AWS SDK the Lambda runtime provides: the template carries this file inline,
 * so the company can read exactly what runs in its account.
 */
'use strict';
const crypto = require('node:crypto');

const RELEASE_ID = /^[a-z0-9][a-z0-9.-]{0,62}$/;
const PCR = /^[0-9a-f]{64}$|^[0-9a-f]{96}$/;
const DAY_MS = 24 * 60 * 60 * 1000;
const LINK_DAYS = 30;
/** A pending release is announced again, with fresh links, this often until it is accepted or vetoed. */
const REMIND_DAYS = 7;
const KEEP = 2;
/** A feed older than this is stale: nothing is accepted on it until a fresh one arrives, and the administrators are told. */
const STALE_DAYS = 7;
const FEED_STATE = '_feed';
const SID_PREFIX = 'DiologRelease';

function sidFor(id) {
  return SID_PREFIX + id.replace(/[^A-Za-z0-9]/g, 'x');
}

const BINDING = '_binding';
/** Rows of the company's table that are releases, as opposed to the feed state, the binding and trust sets. */
const isRelease = i => i && !String(i.id).startsWith('_');
const BINDING_CONTEXT = 'diolog-binding-v1:';
const KMS_KEY_ARN = /^arn:aws:kms:[a-z0-9-]+:(\d{12}):key\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
/** The binding's ten fields and their patterns, the same as diolog-node-bind's on the node (image description). */
const BINDING_FIELDS = {
  v: /^1$/,
  account: /^\d{12}$/,
  cell: /^[a-z0-9]([a-z0-9-]{0,38}[a-z0-9])?$/,
  contentKey: KMS_KEY_ARN,
  settingsKey: KMS_KEY_ARN,
  settingsPublicKey: /^[A-Za-z0-9+/]{100,400}={0,2}$/,
  idpIssuer: /^https:\/\/[A-Za-z0-9.-]+(\/[A-Za-z0-9._~/-]*)?$/,
  idpClientId: /^[A-Za-z0-9._-]{8,128}$/,
  idpHostedDomain: /^(([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63})?$/,
  acceptorUrl: /^https:\/\/[a-z0-9]{20,64}\.lambda-url\.[a-z0-9-]+\.on\.aws\/$/,
};
const GOOGLE = 'https://accounts.google.com';

/** The binding's one byte form: keys sorted, no spaces; every value is ASCII from its pattern, as on the node. */
function canonicalBinding(b) {
  const names = Object.keys(BINDING_FIELDS);
  if (!b || typeof b !== 'object' || Object.keys(b).length !== names.length || !names.every(n => Object.prototype.hasOwnProperty.call(b, n))) {
    throw new Error(`the binding must have exactly the fields ${[...names].sort().join(', ')}`);
  }
  for (const n of names) if (typeof b[n] !== 'string' || !BINDING_FIELDS[n].test(b[n])) throw new Error(`the binding's ${n} is not valid`);
  for (const n of ['contentKey', 'settingsKey']) if (KMS_KEY_ARN.exec(b[n])[1] !== b.account) throw new Error(`the binding's ${n} is not in the company's account ${b.account}`);
  if ((b.idpIssuer === GOOGLE) !== Boolean(b.idpHostedDomain)) throw new Error('the binding names a hosted domain exactly when its provider is Google');
  return JSON.stringify(Object.fromEntries([...names].sort().map(n => [n, b[n]])));
}
/** What the settings key signs and PCR15 measures. */
function bindingMessage(b) {
  return Buffer.from(BINDING_CONTEXT + canonicalBinding(b), 'ascii');
}
/** PCR15 after diolog-node-bind's one extension from zero, in the bank given: H(zeros || H(message)). */
function bindingPcr15(b, bank) {
  const digest = crypto.createHash(bank).update(bindingMessage(b)).digest();
  return crypto.createHash(bank).update(Buffer.concat([Buffer.alloc(digest.length), digest])).digest('hex');
}
/**
 * Trust-bearing settings (decision 2026-11-28-cells-control-path): the values in a cell's settings document that decide
 * who can read the company's data. Diolog proposes a set (signed by its settings key); an administrator accepts it from
 * the company's own notice; the acceptor then countersigns it with the company's settings key under the next trust
 * sequence. The node applies only the set the acceptor says is current, asked directly (?trust=current), so an older
 * countersigned set cannot be replayed to it.
 */
const TRUST_CONTEXT = 'diolog-trust-v1:';
const TRUST_CURRENT_CONTEXT = 'diolog-trust-current-v1:';
const TRUST_CURRENT = '_trust_current';
/** The digest of the proposal last read from Diolog: only it can be accepted, so an older link cannot bring back an older set. */
const TRUST_PROPOSAL = '_trust_proposal';
const PRINTABLE = /^[\x20-\x7e]*$/;
const ACCOUNT_ID = /^[0-9]{12}$/;
/** The roles workload identity gives a cell (cluster.ts: `<cluster>-wi-<key>`), and the buckets it makes (bucketPrefix).
 *  The account is Diolog's, as the company's template was installed with and the image pins; it is never assumed here. */
const roleFor = (cell, diologAccount) => new RegExp(`^arn:aws:iam::${diologAccount}:role/diolog-cell-${cell}-wi-(backup|bedrock|dns|api)$`);
const BUCKETS = { 'data:mongo.percona.backup.bucket': 'backups', 'app:mail.bucket': 'mail' };
const canonFlat = o => JSON.stringify(Object.fromEntries(Object.keys(o).sort().map(k => [k, o[k]])));
function trustSigningMessage(trust, trustSequence) {
  return Buffer.from(TRUST_CONTEXT + canonFlat({ ...trust, trustSequence }), 'ascii');
}
function trustCurrentMessage(statement) {
  return Buffer.from(TRUST_CURRENT_CONTEXT + canonFlat(statement), 'ascii');
}

/**
 * A proposal is { v: '1', cell, trust }, trust being the document's trust-bearing values keyed `<chart>:<path>` plus
 * `cell`. It is refused unless Diolog's settings key signed it and what the acceptor can check for itself holds: the
 * cell, the content key, the backup prefix, and every role and bucket being this cell's. `diologAccount` is the
 * account the roles must be in, so a caller that has none checks nothing and is refused here instead.
 */
function verifyTrustProposal(body, signatureB64, diologSettingsKeyPem, cell, contentKeyArn, diologAccount) {
  if (!ACCOUNT_ID.test(String(diologAccount))) throw new Error("the trust proposal cannot be checked without Diolog's account id");
  if (!crypto.verify('sha256', Buffer.from(body), diologSettingsKeyPem, Buffer.from(String(signatureB64).trim(), 'base64'))) throw new Error("the trust proposal is not signed by Diolog's settings key");
  const p = JSON.parse(body);
  if (!p || p.v !== '1' || p.cell !== cell || !p.trust || typeof p.trust !== 'object') throw new Error(`the trust proposal is not version 1 for cell ${cell}`);
  const t = p.trust;
  if ('trustSequence' in t) throw new Error('the trust sequence is the acceptor\'s to give');
  for (const [k, v] of Object.entries(t)) {
    if (k !== 'cell' && !/^(data|app|addons|env):[A-Za-z0-9_.-]{1,128}$/.test(k) && !/^env-secret:[A-Za-z]{1,16}\/[A-Z_][A-Z0-9_]{0,127}$/.test(k)) throw new Error(`the trust proposal names ${k}`);
    if (k.startsWith('env-secret:') && !/^[0-9a-f]{64}$/.test(String(v))) throw new Error(`${k} is not a SHA-256`);
    const ok = typeof v === 'string' || typeof v === 'boolean' || Number.isSafeInteger(v) || (Array.isArray(v) && v.every(x => typeof x === 'string'));
    if (!ok) throw new Error(`the trust proposal's ${k} is not a plain value`);
    for (const x of [v].flat()) {
      if (typeof x !== 'string') continue;
      // Printable ASCII only: what the administrator reads, what is signed and what the node checks are then one string.
      if (!PRINTABLE.test(x)) throw new Error(`the trust proposal's ${k} is not printable ASCII`);
      if (x.startsWith('arn:aws:iam:') && !roleFor(cell, diologAccount).test(x)) throw new Error(`${k} names a role that is not this cell's`);
      if (x.startsWith('arn:aws:kms:') && x !== contentKeyArn) throw new Error(`${k} names a key that is not this company's content key`);
      if (x.startsWith('arn:') && !/^arn:aws:(iam|kms|bedrock):/.test(x)) throw new Error(`${k} names a kind of resource the acceptor cannot check`);
    }
  }
  if (t.cell !== cell || t['data:cell.id'] !== cell || t['app:cell.id'] !== cell) throw new Error('the trust proposal is for another cell');
  if (t['data:keyBroker.keyArn'] !== contentKeyArn) throw new Error('the trust proposal does not name this company\'s content key');
  if ('data:mongo.percona.backup.prefix' in t && t['data:mongo.percona.backup.prefix'] !== cell) throw new Error('the backup prefix is not this cell');
  for (const [k, kind] of Object.entries(BUCKETS)) {
    if (k in t && !new RegExp(`^diolog-cell-${cell}-${kind}-[a-z0-9]{1,40}$`).test(String(t[k]))) throw new Error(`${k} is not this cell's bucket`);
  }
  return t;
}

/** The bank a release is measured in, read from its PCR4: 96 hex digits is SHA-384, 64 is SHA-256. */
function bankFor(pcr4) {
  return pcr4.length === 96 ? 'sha384' : 'sha256';
}

/**
 * The feed is { sequence, issuedAt, releases: [{ id, publishedAt, pcr4, pcr12, source }], revoked: [ids] }, signed by
 * the release key (cosign sign-blob), which only Diolog's MFA-gated publisher holds. sequence rises with every publish,
 * so an older signed feed (one that hides a later revocation) is refused. Freshness is a separate statement signed by a
 * separate key (verifyFreshness), so the job that keeps the feed fresh can never sign release content.
 */
function verifyFeed(body, signatureB64, publicKeyPem) {
  const ok = crypto.verify('sha256', Buffer.from(body), publicKeyPem, Buffer.from(signatureB64.trim(), 'base64'));
  if (!ok) throw new Error('the release feed signature does not verify against the pinned key');
  const feed = JSON.parse(body);
  if (!feed || !Array.isArray(feed.releases)) throw new Error('the release feed has no releases');
  if (!Number.isSafeInteger(feed.sequence) || feed.sequence < 1 || !Number.isFinite(Date.parse(feed.issuedAt))) throw new Error('the release feed has no sequence or issue time');
  const ids = new Set();
  for (const r of feed.releases) {
    if (!RELEASE_ID.test(String(r.id)) || !PCR.test(String(r.pcr4)) || !PCR.test(String(r.pcr12))) throw new Error(`release ${r.id} is malformed`);
    // A release id is published once (registry/src/feed.ts). A feed that lists one twice says two things about it, so
    // the feed is refused whole rather than one of the two being taken.
    if (ids.has(String(r.id))) throw new Error(`the release feed lists release ${r.id} twice`);
    ids.add(String(r.id));
  }
  return { sequence: feed.sequence, issuedAt: Date.parse(feed.issuedAt), releases: feed.releases, revoked: Array.isArray(feed.revoked) ? feed.revoked.map(String) : [] };
}

/**
 * Freshness: { feedSha256, feedSequence, freshAt }, signed by the freshness key. It must name exactly the feed's bytes
 * and sequence; freshAt is how the acceptor tells a feed somebody has stopped vouching for.
 */
function verifyFreshness(body, signatureB64, publicKeyPem, feedBody, feedSequence) {
  const ok = crypto.verify('sha256', Buffer.from(body), publicKeyPem, Buffer.from(signatureB64.trim(), 'base64'));
  if (!ok) throw new Error('the freshness statement does not verify against the pinned freshness key');
  const f = JSON.parse(body);
  const sha = crypto.createHash('sha256').update(feedBody).digest('hex');
  if (f.feedSha256 !== sha || f.feedSequence !== feedSequence) throw new Error('the freshness statement names a different feed');
  const freshAt = Date.parse(f.freshAt);
  if (!Number.isFinite(freshAt)) throw new Error('the freshness statement has no time');
  return { freshAt, feedSha256: sha };
}

// ---- Sigstore's public log (plan 2.2, decision 2026-11-30-cells-sigstore-log) ----
//
// Every release Diolog publishes is entered in rekor.sigstore.dev as a hashedrekord over the release's statement,
// signed by Diolog's release key, so anyone can see every release a company's cell could ever receive. These are the
// checks of apps/key-broker/src/release-log.ts, which the cell's holders and the admin app run, ported here so the
// acceptor needs nothing of Diolog's but the feed: the same statement bytes, the same proof, the same error meanings.
// Rekor's log key is pinned by the template that installed this acceptor (REKOR_PUBLIC_KEY), beside the release key,
// so nothing Diolog sends afterwards can change either.

const logSha256 = (...parts) => crypto.createHash('sha256').update(Buffer.concat(parts)).digest();

/** RFC 9162 2.1.3.2: the root a leaf and its audit path reach. */
function rootFromInclusionProof(index, treeSize, leaf, path) {
  if (!(Number.isSafeInteger(index) && Number.isSafeInteger(treeSize) && index >= 0 && index < treeSize)) throw new Error("the proof's index is not inside its tree");
  let fn = BigInt(index), sn = BigInt(treeSize - 1), r = logSha256(Buffer.from([0]), leaf);
  for (const p of path) {
    if (sn === 0n) throw new Error('the proof is longer than its tree');
    if ((fn & 1n) === 1n || fn === sn) {
      r = logSha256(Buffer.from([1]), p, r);
      if ((fn & 1n) === 0n) while ((fn & 1n) === 0n && fn !== 0n) { fn >>= 1n; sn >>= 1n; }
    } else {
      r = logSha256(Buffer.from([1]), r, p);
    }
    fn >>= 1n; sn >>= 1n;
  }
  if (sn !== 0n) throw new Error('the proof is shorter than its tree');
  return r;
}

/** A signed note's root and size, after checking its signature by the log's key. */
function logCheckpoint(note, rekorKeyPem) {
  const split = note.indexOf('\n\n');
  if (split < 0) throw new Error('the checkpoint is not a signed note');
  const text = note.slice(0, split + 1);
  const lines = text.split('\n');
  if (lines.length < 4 || !/^\d+$/.test(lines[1])) throw new Error('the checkpoint does not name a size and a root');
  const sigs = note.slice(split + 2).split('\n').filter(Boolean);
  const origin = lines[0];
  const ok = sigs.some(line => {
    const m = /^— (\S+) ([A-Za-z0-9+/=]+)$/.exec(line);
    if (!m || !origin.startsWith(m[1])) return false;
    const raw = Buffer.from(m[2], 'base64');
    return raw.length > 4 && crypto.verify('sha256', Buffer.from(text, 'utf8'), rekorKeyPem, raw.subarray(4));
  });
  if (!ok) throw new Error("the checkpoint is not signed by the log's key");
  return { size: Number(lines[1]), root: Buffer.from(lines[2], 'base64') };
}

/** Canonical JSON (RFC 8785 for these four fields): keys sorted, no whitespace. */
function canonicalLogJson(o) {
  return Buffer.from(JSON.stringify(Object.fromEntries(Object.keys(o).sort().map(k => [k, o[k]]))), 'utf8');
}

/** An entry checked against Rekor's pinned key: its signed timestamp, its inclusion proof and the signed checkpoint. */
function verifyRekorEntry(entry, rekorKeyPem) {
  if (!entry || typeof entry !== 'object' || !entry.verification || typeof entry.verification !== 'object') throw new Error('the entry has no verification');
  const set = canonicalLogJson({ body: entry.body, integratedTime: entry.integratedTime, logID: entry.logID, logIndex: entry.logIndex });
  if (!crypto.verify('sha256', set, rekorKeyPem, Buffer.from(String(entry.verification.signedEntryTimestamp || ''), 'base64'))) throw new Error("the entry's signed timestamp is not Rekor's");
  const proof = entry.verification.inclusionProof;
  if (!proof || typeof proof !== 'object' || !Array.isArray(proof.hashes)) throw new Error('the entry has no inclusion proof');
  const body = Buffer.from(String(entry.body || ''), 'base64');
  const root = rootFromInclusionProof(proof.logIndex, proof.treeSize, body, proof.hashes.map(h => Buffer.from(String(h), 'hex')));
  if (!root.equals(Buffer.from(String(proof.rootHash || ''), 'hex'))) throw new Error('the inclusion proof does not reach its root');
  const cp = logCheckpoint(String(proof.checkpoint || ''), rekorKeyPem);
  if (cp.size !== proof.treeSize || !cp.root.equals(root)) throw new Error("the checkpoint does not name the proof's root and size");
  return JSON.parse(body.toString('utf8'));
}

/**
 * The release statement: what the log records about a release, in one byte form (keys sorted at every level, no
 * spaces), exactly as releaseStatement writes it in apps/key-broker/src/release-log.ts.
 */
function releaseLogStatement(r) {
  const images = Object.keys(r.images).sort().map(k => `${JSON.stringify(k)}:${JSON.stringify(r.images[k])}`).join(',');
  return Buffer.from(`{"id":${JSON.stringify(r.id)},"images":{${images}},"kind":"diolog-cell-release","pcr12":${JSON.stringify(r.pcr12)},"pcr4":${JSON.stringify(r.pcr4)},"source":${JSON.stringify(r.source)},"v":"1"}`, 'utf8');
}

/** A release's log entry: in the log, and a hashedrekord over this statement signed by Diolog's release key. */
function verifyReleaseEntry(entry, statement, rekorKeyPem, releaseKeyPem) {
  const body = verifyRekorEntry(entry, rekorKeyPem);
  if (body.kind !== 'hashedrekord') throw new Error('the entry is not a hashedrekord');
  const hash = body.spec && body.spec.data ? body.spec.data.hash : undefined;
  if (!hash || hash.algorithm !== 'sha256' || hash.value !== logSha256(statement).toString('hex')) throw new Error("the entry is not over this release's statement");
  const signature = (body.spec && body.spec.signature) || {};
  const pem = Buffer.from(String((signature.publicKey && signature.publicKey.content) || ''), 'base64').toString('utf8');
  let signer;
  try {
    signer = crypto.createPublicKey(pem);
  } catch {
    throw new Error('the entry names no public key');
  }
  const der = k => k.export({ type: 'spki', format: 'der' });
  const releaseKey = crypto.createPublicKey(releaseKeyPem);
  if (!der(signer).equals(der(releaseKey))) throw new Error("the entry is not signed by Diolog's release key");
  if (!crypto.verify('sha256', statement, releaseKey, Buffer.from(String(signature.content || ''), 'base64'))) throw new Error("the release key's signature over the statement does not verify");
  return { logIndex: entry.logIndex, integratedTime: entry.integratedTime };
}

// ---- The origin probe (decision 2026-11-28-cells-trust-bootstrap, next step 4) ----
//
// Once an hour the acceptor asks the cell's node itself, at its own address and port 8443 rather than through
// CloudFront, for a NitroTPM attestation document over a nonce made here. The document must be signed by AWS's Nitro
// attestation PKI (the root pinned by the fingerprint AWS publishes), be fresh, carry this probe's nonce, name this cell
// and the certificate the node served on that very connection, and report PCR4, PCR12 and PCR15 that one of the
// release statements in the company's own key policy names. Anything else, or no answer, is told to the administrators.

/** AWS_NitroEnclaves_Root-G1's SHA-256 fingerprint, as AWS publishes it for NitroTPM documents (CN=aws.nitro-enclaves). */
const NITRO_ROOT_SHA256 = '64:1A:03:21:A3:E2:44:EF:E4:56:46:31:95:D6:06:31:7E:D7:CD:CC:3C:17:56:E0:98:93:F3:C6:8F:79:BB:5B';
const PROBE_STATE = '_probe';
const KEY_USE_STATE = '_keyuse';
/** The calls that use the key's material: what Diolog's node does, and what nobody else should. */
const KEY_CRYPTO_EVENTS = ['Decrypt', 'GenerateDataKey'];
/** Calls that only read about the key, which the company's own administrators may make freely. */
const KEY_READ_EVENTS = ['DescribeKey', 'GetKeyPolicy', 'GetKeyRotationStatus', 'ListResourceTags', 'ListGrants', 'ListKeyPolicies', 'ListAliases', 'GetPublicKey'];
const KEY_NOTICES_PER_HOUR = 10;

/**
 * Whether a trail's selectors record every management event, as the template made it: a basic selector with management
 * events, read and write, and no excluded source; or an advanced selector whose one condition is the management
 * category.
 */
function recordsAllManagementEvents(t) {
  const advanced = Array.isArray(t.advancedEventSelectors) ? t.advancedEventSelectors : [];
  if (advanced.length) {
    return advanced.some(sel => {
      const f = sel.FieldSelectors || [];
      return f.length === 1 && f[0].Field === 'eventCategory' && Array.isArray(f[0].Equals) && f[0].Equals.length === 1 && f[0].Equals[0] === 'Management' &&
        ['StartsWith', 'NotEquals', 'NotStartsWith', 'EndsWith', 'NotEndsWith'].every(k => !f[0][k]);
    });
  }
  return (t.eventSelectors || []).some(sel => sel.IncludeManagementEvents === true && sel.ReadWriteType === 'All' && !(sel.ExcludeManagementEventSources || []).length);
}
const PROBE_FRESH_MS = 5 * 60 * 1000;

/** CBOR (RFC 8949), definite lengths only: the subset a Nitro attestation document is written in. */
function cborDecode(buf) {
  let i = 0;
  const need = n => { if (n > buf.length - i) throw new Error('the CBOR ends early'); };
  function len(ai) {
    if (ai < 24) return ai;
    const size = { 24: 1, 25: 2, 26: 4, 27: 8 }[ai];
    if (!size) throw new Error('indefinite or reserved CBOR lengths are not accepted');
    need(size);
    const v = size === 8 ? buf.readBigUInt64BE(i) : BigInt(buf.readUIntBE(i, size));
    i += size;
    if (v > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error('a CBOR number is too large');
    return Number(v);
  }
  function item(depth) {
    if (depth > 16) throw new Error('the CBOR is nested too deeply');
    need(1);
    const b = buf[i++], major = b >> 5, ai = b & 31;
    if (major === 0) return len(ai);
    if (major === 1) return -1 - len(ai);
    if (major === 2 || major === 3) {
      const n = len(ai);
      need(n);
      const v = Buffer.from(buf.subarray(i, i + n));
      i += n;
      return major === 2 ? v : new TextDecoder('utf-8', { fatal: true }).decode(v);
    }
    if (major === 4) { const n = len(ai); need(n); const a = []; for (let k = 0; k < n; k++) a.push(item(depth + 1)); return a; }
    if (major === 5) {
      const n = len(ai);
      need(n * 2);
      const m = new Map();
      for (let k = 0; k < n; k++) { const key = item(depth + 1); if (m.has(key)) throw new Error('a CBOR map repeats a key'); m.set(key, item(depth + 1)); }
      return m;
    }
    if (major === 6) return { tag: len(ai), value: item(depth + 1) };
    if (ai === 20) return false;
    if (ai === 21) return true;
    if (ai === 22) return null;
    throw new Error('a CBOR simple value or float is not expected here');
  }
  const v = item(0);
  if (i !== buf.length) throw new Error('bytes follow the CBOR item');
  return v;
}

function cborEncode(v) {
  const head = (major, n) => {
    if (n < 24) return Buffer.from([(major << 5) | n]);
    if (n < 0x100) return Buffer.from([(major << 5) | 24, n]);
    if (n < 0x10000) { const b = Buffer.alloc(3); b[0] = (major << 5) | 25; b.writeUInt16BE(n, 1); return b; }
    if (n < 0x100000000) { const b = Buffer.alloc(5); b[0] = (major << 5) | 26; b.writeUInt32BE(n, 1); return b; }
    const b = Buffer.alloc(9); b[0] = (major << 5) | 27; b.writeBigUInt64BE(BigInt(n), 1); return b;
  };
  if (Buffer.isBuffer(v)) return Buffer.concat([head(2, v.length), v]);
  if (typeof v === 'string') { const b = Buffer.from(v, 'utf8'); return Buffer.concat([head(3, b.length), b]); }
  if (typeof v === 'number' && Number.isSafeInteger(v)) return v >= 0 ? head(0, v) : head(1, -1 - v);
  if (v === null) return Buffer.from([0xf6]);
  if (typeof v === 'boolean') return Buffer.from([v ? 0xf5 : 0xf4]);
  if (Array.isArray(v)) return Buffer.concat([head(4, v.length), ...v.map(cborEncode)]);
  if (v instanceof Map) return Buffer.concat([head(5, v.size), ...[...v].flatMap(([k, x]) => [cborEncode(k), cborEncode(x)])]);
  if (v && typeof v === 'object' && Number.isSafeInteger(v.tag)) return Buffer.concat([head(6, v.tag), cborEncode(v.value)]);
  throw new Error('a value CBOR here cannot carry');
}

/**
 * A NitroTPM attestation document checked as AWS's validation guide describes: COSE_Sign1 with ES384, the CA bundle
 * from the pinned root down to the document's certificate, every certificate in date, and the signature over the
 * payload. Returns the payload's fields; throws on anything else.
 */
function verifyNitroAttestation(doc, { rootFingerprint256 = NITRO_ROOT_SHA256, now }) {
  let cose = cborDecode(doc);
  if (cose && cose.tag === 18) cose = cose.value;
  if (!Array.isArray(cose) || cose.length !== 4) throw new Error('the document is not COSE_Sign1');
  const [protectedBytes, , payload, signature] = cose;
  if (![protectedBytes, payload, signature].every(Buffer.isBuffer)) throw new Error('the document is not COSE_Sign1');
  const prot = cborDecode(protectedBytes);
  if (!(prot instanceof Map) || prot.get(1) !== -35) throw new Error('the document is not signed with ES384');
  const body = cborDecode(payload);
  if (!(body instanceof Map)) throw new Error("the document's payload is not a map");
  const get = (k, check, what) => { const v = body.get(k); if (!check(v)) throw new Error(`the document's ${k} is not ${what}`); return v; };
  const optionalBytes = v => v === undefined || v === null || Buffer.isBuffer(v);
  const moduleId = get('module_id', v => typeof v === 'string' && v.length > 0, 'a module id');
  const timestamp = get('timestamp', v => Number.isSafeInteger(v) && v > 0, 'a time');
  get('digest', v => v === 'SHA384', 'SHA384');
  const pcrMap = get('nitrotpm_pcrs', v => v instanceof Map && v.size > 0, 'a PCR map');
  const certificate = get('certificate', Buffer.isBuffer, 'a certificate');
  const cabundle = get('cabundle', v => Array.isArray(v) && v.length > 0 && v.every(Buffer.isBuffer), 'a CA bundle');
  for (const k of ['public_key', 'user_data', 'nonce']) get(k, optionalBytes, 'bytes');
  const pcrs = {};
  for (const [k, v] of pcrMap) {
    if (!Number.isSafeInteger(k) || k < 0 || k > 31 || !Buffer.isBuffer(v) || v.length !== 48) throw new Error('a PCR in the document is not a SHA-384 register');
    pcrs[k] = v.toString('hex');
  }
  const chain = [...cabundle, certificate].map(der => new crypto.X509Certificate(der));
  if (chain[0].fingerprint256 !== rootFingerprint256) throw new Error("the document's CA bundle does not start at AWS's Nitro attestation root");
  for (let k = 0; k < chain.length; k++) {
    const c = chain[k];
    if (now < Date.parse(c.validFrom) || now > Date.parse(c.validTo)) throw new Error(`certificate ${k} in the document's chain is not in date`);
    if (k < chain.length - 1 && !c.ca) throw new Error(`certificate ${k} in the document's chain is not a CA`);
    if (k > 0 && !(c.checkIssued(chain[k - 1]) && c.verify(chain[k - 1].publicKey))) throw new Error(`certificate ${k} in the document's chain is not issued by the one before it`);
  }
  const toSign = cborEncode(['Signature1', protectedBytes, Buffer.alloc(0), payload]);
  if (!crypto.verify('sha384', toSign, { key: chain[chain.length - 1].publicKey, dsaEncoding: 'ieee-p1363' }, signature)) throw new Error("the document's signature does not verify");
  return { moduleId, timestamp, pcrs, nonce: body.get('nonce') || null, userData: body.get('user_data') || null };
}

/** Let's Encrypt's account URL, as cert-manager records it for the node's own ACME account (apps/key-broker/src/attest.ts). */
const ACME_ACCOUNT = /^https:\/\/acme-v02\.api\.letsencrypt\.org\/acme\/acct\/[0-9]{1,20}$/;

/**
 * What is wrong with a hostname's CAA records for a company's own domain (RFC 8659, RFC 8657), or null: exactly one
 * issue record, for letsencrypt.org, naming this account and only HTTP-01, and no issuewild record allowing anyone.
 * records: [{ flags, tag, value }].
 */
function caaProblem(records, account) {
  const issue = records.filter(r => String(r.tag).toLowerCase() === 'issue');
  const wild = records.filter(r => String(r.tag).toLowerCase() === 'issuewild');
  if (issue.length !== 1) return `it has ${issue.length} CAA issue records, not exactly one`;
  if (wild.some(r => String(r.value).trim() !== ';')) return 'a CAA issuewild record lets a CA issue for it';
  // Parsed as strictly as a CA would read it, so nothing the acceptor accepts reads differently there: the issuer domain,
  // then exactly the two parameters, each once, names exact, values exact.
  const [ca, ...params] = String(issue[0].value).split(';').map(x => x.trim());
  if (ca !== 'letsencrypt.org') return `its CAA record names ${ca || 'no CA'}, not letsencrypt.org`;
  const p = {};
  for (const x of params) {
    const i = x.indexOf('=');
    if (i < 1) return 'its CAA record has a parameter without a value';
    const name = x.slice(0, i);
    if (name !== 'accounturi' && name !== 'validationmethods') return `its CAA record has a parameter ${name} the acceptor does not check`;
    if (name in p) return `its CAA record names ${name} twice`;
    p[name] = x.slice(i + 1);
  }
  if (p.accounturi !== account) return "its CAA record does not name this node's ACME account";
  if (p.validationmethods !== 'http-01') return 'its CAA record does not limit validation to http-01';
  return null;
}

/** SHA-256 of a certificate's SubjectPublicKeyInfo, as the key broker names it (apps/key-broker/src/attest.ts). */
function spkiSha256(certDer) {
  return crypto.createHash('sha256').update(new crypto.X509Certificate(certDer).publicKey.export({ type: 'spki', format: 'der' })).digest('hex');
}

function linkSignature(secret, release, action, expires) {
  return crypto.createHmac('sha256', secret).update(`${release}:${action}:${expires}`).digest('hex');
}

function releaseStatement(nodeRoleArn, r, binding) {
  return {
    Sid: sidFor(r.id),
    Effect: 'Allow',
    Principal: { AWS: nodeRoleArn },
    Action: ['kms:Decrypt', 'kms:GenerateDataKey'],
    Resource: '*',
    Condition: { StringEqualsIgnoreCase: {
      'kms:RecipientAttestation:NitroTPMPCR4': r.pcr4,
      'kms:RecipientAttestation:NitroTPMPCR12': r.pcr12,
      'kms:RecipientAttestation:NitroTPMPCR15': bindingPcr15(binding, bankFor(r.pcr4)),
    } },
  };
}

/**
 * The acceptor's logic over injected clients, so it can be tested without AWS:
 *   store: { get(id), put(item), list() }   the company's table
 *   kms:   { getPolicy(), putPolicy(doc) }  the company's content key
 *   signer: { publicKey(), sign(message) } the company's settings key (DER public key, DER ECDSA P-384 signature)
 *   notify(subject, text)                  the company's topic
 *   fetchFeed() -> { body, signature, freshness, freshnessSignature }
 */
function createAcceptor({ store, kms, signer, notify, fetchFeed, fetchTrust, probeOrigin, resolveCaa, nitroRootFingerprint256 = NITRO_ROOT_SHA256, diologAccount, acceptorRoleName, trailStatus, diologSettingsKeyPem, secret, publicKeyPem, freshnessKeyPem, rekorKeyPem, nodeRoleArn, mode, delayDays, linkBase, now = () => Date.now() }) {
  if (!publicKeyPem || !freshnessKeyPem) throw new Error('the acceptor needs the release key and the freshness key');
  if (!rekorKeyPem) throw new Error("the acceptor needs Rekor's log key, which its template pinned");
  if (!ACCOUNT_ID.test(String(diologAccount))) throw new Error("the acceptor needs Diolog's account id, which its template gave it: it checks every role a proposal names against it");
  if (mode !== 'delayed' && mode !== 'explicit') throw new Error('mode is delayed or explicit');
  const delayMs = Number(delayDays) * DAY_MS;
  if (mode === 'delayed' && !(delayMs >= DAY_MS)) throw new Error('the delay is at least one day');
  if (!/^https:\/\//.test(String(linkBase))) throw new Error('the acceptor needs its own https address for links');

  function links(id) {
    const expires = now() + LINK_DAYS * DAY_MS;
    const make = action => `${linkBase}?release=${encodeURIComponent(id)}&action=${action}&expires=${expires}&sig=${linkSignature(secret, id, action, expires)}`;
    return { veto: make('veto'), accept: make('accept') };
  }

  /** The company's own binding, written at install; without it no release statement can be made. */
  async function binding() {
    const b = await store.get(BINDING);
    if (!b || !b.binding) throw new Error('the acceptor has not been installed: there is no binding to pin');
    canonicalBinding(b.binding);
    return b.binding;
  }

  /**
   * Why a release the feed offers is not in Sigstore's public log, or null (plan 2.2). The entry must be over this
   * release's own statement — its id, measurements, source commit and images — and signed by the release key this
   * acceptor pins, so the company accepts nothing Diolog has not shown the world. A release that fails this is never
   * accepted, however long it has waited.
   */
  function notInPublicLog(r) {
    if (!r.log || typeof r.log !== 'object') return 'Diolog has published no entry for it';
    if (!/^[0-9a-f]{40}$/.test(String(r.source || '')) || !r.images || typeof r.images !== 'object' || Array.isArray(r.images)
      || !Object.keys(r.images).length || !Object.values(r.images).every(v => typeof v === 'string')) {
      return 'the feed gives it no source commit and images, so its entry cannot be checked';
    }
    try {
      verifyReleaseEntry(r.log, releaseLogStatement(r), rekorKeyPem, publicKeyPem);
      return null;
    } catch (e) {
      return e instanceof Error ? e.message : String(e);
    }
  }

  async function writePolicy(accepted, revoked) {
    const bound = await binding();
    const doc = JSON.parse(await kms.getPolicy());
    const isRelease = st => String(st.Sid || '').startsWith(SID_PREFIX);
    const known = new Set(accepted.map(r => sidFor(r.id)));
    const revokedSids = new Set(revoked.map(sidFor));
    const fresh = accepted.filter(r => !revoked.includes(r.id)).sort((x, y) => y.acceptedAt - x.acceptedAt).map(r => releaseStatement(nodeRoleArn, r, bound));
    // A release statement this table does not know, such as the one the template installed, counts as the oldest accepted.
    const carried = doc.Statement.filter(st => isRelease(st) && !known.has(st.Sid) && !revokedSids.has(st.Sid));
    const keep = [...fresh, ...carried].slice(0, KEEP);
    doc.Statement = doc.Statement.filter(st => !isRelease(st)).concat(keep);
    await kms.putPolicy(JSON.stringify(doc));
    return keep.map(st => st.Sid.slice(SID_PREFIX.length));
  }

  /**
   * The statement an entry has to cover: what this acceptor recorded about the release when it first saw it — its id,
   * measurements, source commit and images. The statement is built from the record rather than from the feed, so the
   * only values an entry can ever vouch for are the ones that would go into the key policy. Null when the record
   * carries no source commit and images, which no entry can then cover.
   */
  function recordedStatement(row) {
    if (!/^[0-9a-f]{40}$/.test(String(row.source || ''))) return null;
    const images = row.images;
    if (!images || typeof images !== 'object' || Array.isArray(images) || !Object.keys(images).length
      || !Object.values(images).every(v => typeof v === 'string')) return null;
    return releaseLogStatement({ id: String(row.id), pcr4: String(row.pcr4), pcr12: String(row.pcr12), source: String(row.source), images });
  }

  /**
   * Why a release the feed offers is not in Sigstore's public log, or null (plan 2.2). The entry must be over the
   * statement of what this acceptor recorded about the release, and signed by the release key this acceptor pins, so
   * the company accepts nothing Diolog has not shown the world — and nothing but the measurements the log covers. A
   * release that fails this is never accepted, however long it has waited.
   */
  function notInPublicLog(r, row) {
    if (!r.log || typeof r.log !== 'object') return 'Diolog has published no entry for it';
    const statement = recordedStatement(row);
    if (!statement) return 'the feed gives it no source commit and images, so no entry can cover it';
    try {
      verifyReleaseEntry(r.log, statement, rekorKeyPem, publicKeyPem);
      return null;
    } catch (e) {
      return e instanceof Error ? e.message : String(e);
    }
  }

  /** The release as a record of it: what is stored, what the log statement is built from, and what the policy gets. */
  function recordOf(r) {
    const images = r.images && typeof r.images === 'object' && !Array.isArray(r.images)
      ? Object.fromEntries(Object.keys(r.images).sort().map(k => [k, r.images[k]])) : {};
    return { id: String(r.id), pcr4: String(r.pcr4).toLowerCase(), pcr12: String(r.pcr12).toLowerCase(), source: String(r.source || ''), images };
  }

  /**
   * What the feed now says about a release that differs from what this acceptor recorded when it first saw it, or
   * null. A release id is published once and never changed (feed.ts), so a feed that serves other measurements, another
   * commit or other images under an id already recorded here is not a release this company ever saw: it is refused and
   * the record is marked conflicting, which no later feed can undo.
   */
  function changedSinceFirstSeen(r, row) {
    const now = recordOf(r);
    if (now.pcr4 !== String(row.pcr4).toLowerCase() || now.pcr12 !== String(row.pcr12).toLowerCase()) {
      return `its measurements changed (PCR4 ${now.pcr4.slice(0, 12)}, PCR12 ${now.pcr12.slice(0, 12)}; recorded here as ${String(row.pcr4).slice(0, 12)}, ${String(row.pcr12).slice(0, 12)})`;
    }
    if (now.source !== String(row.source || '')) return `its source commit changed (${now.source || 'none'}; recorded here as ${row.source || 'none'})`;
    if (row.images && JSON.stringify(now.images) !== JSON.stringify(recordOf({ ...row, images: row.images }).images)) return 'its images changed';
    return null;
  }

  async function accept(item, logged, revoked, how) {
    const accepted = (await store.list()).filter(i => i.state === 'accepted' && isRelease(i));
    // The measurements come from the release whose entry was just verified, never from the record alone, so the key
    // policy can only ever carry what the public log covers.
    const r = recordOf(logged);
    const updated = { ...item, pcr4: r.pcr4, pcr12: r.pcr12, source: r.source, images: r.images, state: 'accepted', acceptedAt: now(), acceptedBy: how };
    await store.put(updated);
    const live = await writePolicy([...accepted.filter(i => i.id !== item.id), updated], revoked);
    await notify(`Diolog release ${item.id} accepted`, `Release ${item.id} may now read your content (${how}). Releases able to decrypt: ${live.join(', ')}.`);
  }

  /** Verifies the feed, refuses one older than the newest seen, and reports whether it is fresh enough to accept on. */
  async function currentFeed() {
    const got = await fetchFeed();
    const feed = verifyFeed(got.body, got.signature, publicKeyPem);
    // Freshness only decides whether anything may be accepted. A missing or bad statement makes the feed not fresh; the
    // release-signed revocations and the replay checks below still apply.
    const sha = crypto.createHash('sha256').update(got.body).digest('hex');
    let freshness = null;
    let freshnessError = null;
    try { freshness = verifyFreshness(got.freshness, got.freshnessSignature, freshnessKeyPem, got.body, feed.sequence); } catch (e) { freshnessError = e instanceof Error ? e.message : String(e); }
    const state = await store.get(FEED_STATE);
    // A lower sequence, or the same sequence with different bytes, is a replay: refused.
    if (state && feed.sequence < state.sequence) throw new Error(`the release feed went back from sequence ${state.sequence} to ${feed.sequence}; refusing it`);
    if (state && feed.sequence === state.sequence && state.sha256 && state.sha256 !== sha) throw new Error(`the release feed changed at sequence ${feed.sequence}; refusing it`);
    if (!state || feed.sequence > state.sequence || !state.sha256) await store.put({ id: FEED_STATE, sequence: feed.sequence, sha256: sha });
    return { ...feed, fresh: Boolean(freshness) && now() - freshness.freshAt <= STALE_DAYS * DAY_MS, freshAt: freshness ? freshness.freshAt : null, freshnessError };
  }

  function trustLinks(digest) {
    const expires = now() + LINK_DAYS * DAY_MS;
    const make = action => `${linkBase}?trust=${digest}&action=${action}&expires=${expires}&sig=${linkSignature(secret, `trust:${digest}`, action, expires)}`;
    return { veto: make('veto'), accept: make('accept') };
  }
  const trustId = digest => `_trust-${digest}`;
  const describeTrust = t => Object.keys(t).sort().map(k => `  ${k} = ${JSON.stringify(t[k])}`).join('\n');

  /** Reads Diolog's proposed trust-bearing settings for this cell, and asks the administrators about a new set. */
  async function reviewTrust(report) {
    if (!fetchTrust) return;
    const got = await fetchTrust();
    if (!got) return;
    if (!diologSettingsKeyPem) throw new Error("the acceptor has no Diolog settings key to check a trust proposal with");
    const b = await binding();
    const trust = verifyTrustProposal(got.body, got.signature, diologSettingsKeyPem, b.cell, b.contentKey, diologAccount);
    const digest = crypto.createHash('sha256').update(canonFlat(trust)).digest('hex');
    // Only the proposal just read may be accepted; any other still pending is superseded.
    const live = await store.get(TRUST_PROPOSAL);
    if (!live || live.digest !== digest) {
      await store.put({ id: TRUST_PROPOSAL, digest, readAt: now() });
      for (const row of await store.list()) {
        if (String(row.id).startsWith('_trust-') && row.state === 'pending' && row.digest !== digest) await store.put({ ...row, state: 'superseded', supersededAt: now() });
      }
    }
    const current = await store.get(TRUST_CURRENT);
    if (current && current.digest === digest) return;
    const existing = await store.get(trustId(digest));
    if (existing && existing.state !== 'pending') return;
    if (!existing || now() >= (existing.lastNoticeAt || existing.firstSeenAt) + REMIND_DAYS * DAY_MS) {
      await store.put({ ...(existing || { id: trustId(digest), state: 'pending', trust, digest, firstSeenAt: now() }), lastNoticeAt: now() });
      const l = trustLinks(digest);
      await notify(`Diolog cell ${b.cell}: settings that decide who can read your data`, `Diolog proposes these values for your cell. Nothing changes unless you accept them.\n${describeTrust(trust)}\nAccept: ${l.accept}\nVeto: ${l.veto}`);
      report.trustProposed = (report.trustProposed || 0) + 1;
    }
  }

  async function acceptTrust(item) {
    const b = await binding();
    const current = await store.get(TRUST_CURRENT);
    const trustSequence = ((current && current.trustSequence) || 0) + 1;
    const signature = Buffer.from(await signer.sign(trustSigningMessage(item.trust, trustSequence))).toString('base64');
    await store.put({ id: TRUST_CURRENT, trustSequence, digest: item.digest, trust: item.trust, signature, acceptedAt: now() });
    await store.put({ ...item, state: 'accepted', acceptedAt: now(), trustSequence });
    await notify(`Diolog cell ${b.cell}: settings accepted`, `Trust set ${trustSequence} is now the one your cell may run with.`);
  }

  /** The signed statement a node asks for: which countersigned trust set is current, and when this was said. */
  async function currentTrust() {
    const b = await binding();
    const current = await store.get(TRUST_CURRENT);
    if (!current) return { status: 404, json: { error: 'no trust-bearing settings have been accepted for this cell' } };
    const statement = { v: '1', cell: b.cell, trustSequence: current.trustSequence, trustSignature: current.signature, issuedAt: new Date(now()).toISOString().replace(/\.\d{3}Z$/, 'Z') };
    const signature = Buffer.from(await signer.sign(trustCurrentMessage(statement))).toString('base64');
    return { status: 200, json: { statement, signature } };
  }

  async function daily() {
    const report = { seen: 0, accepted: 0, revoked: 0 };
    await trailCheck(report);
    const feed = await currentFeed();
    if (!feed.fresh) {
      const why = feed.freshnessError ? `its freshness statement was refused (${feed.freshnessError})` : `it was last vouched for on ${new Date(feed.freshAt).toISOString().slice(0, 10)}`;
      await notify('Diolog release feed is stale', `The release feed cannot be relied on as current: ${why}. Nothing will be accepted until a fresh one arrives; revocations still apply.`);
    }
    for (const r of feed.releases) {
      const existing = await store.get(r.id);
      if (!existing) {
        // Recorded as the feed first gave it. Everything checked and accepted afterwards is checked against this record.
        const row = { ...recordOf(r), firstSeenAt: now(), lastNoticeAt: now(), state: 'pending' };
        const why = notInPublicLog(r, row);
        // The veto window starts when a release is in the public log, not when it was first sighted.
        if (!why) row.loggedAt = now();
        await store.put(row);
        report.seen++;
        const l = links(r.id);
        const when = why ? `It cannot be accepted: it is not in Sigstore's public log (${why}).`
          : mode === 'delayed' ? `It will be accepted on ${new Date(now() + delayMs).toISOString().slice(0, 10)} unless you veto it.` : 'It will not be accepted until you accept it.';
        await notify(`Diolog release ${r.id} is waiting`, `Release ${r.id} (source ${r.source || 'not given'}) wants to read your content. ${when}\nVeto: ${l.veto}\nAccept now: ${l.accept}`);
        continue;
      }
      // A release already marked conflicting is never accepted, whatever the feed says next.
      if (existing.state === 'conflicting') {
        report.conflicting = (report.conflicting || 0) + 1;
        continue;
      }
      const changed = changedSinceFirstSeen(r, existing);
      if (changed) {
        report.conflicting = (report.conflicting || 0) + 1;
        const told = existing.state === 'pending' || now() >= (existing.lastNoticeAt || existing.firstSeenAt) + REMIND_DAYS * DAY_MS;
        if (existing.state === 'pending') await store.put({ ...existing, state: 'conflicting', conflict: changed, conflictAt: now(), lastNoticeAt: now() });
        else if (told) await store.put({ ...existing, lastNoticeAt: now() });
        if (told) {
          await notify(`Diolog release ${r.id} changed under its own id`, `Diolog's feed now says something different about release ${r.id}: ${changed}. A release is published once and never changed, so this one is refused and will not be accepted, whatever a later feed says. What your key already accepts is unchanged.`);
        }
        continue;
      }
      // Nothing outside Sigstore's public log is ever accepted, whatever the feed says and however long it has waited.
      const unlogged = notInPublicLog(r, existing);
      if (unlogged) {
        report.notInPublicLog = (report.notInPublicLog || 0) + 1;
        if (existing.state === 'pending' && now() >= (existing.lastNoticeAt || existing.firstSeenAt) + REMIND_DAYS * DAY_MS) {
          await store.put({ ...existing, lastNoticeAt: now() });
          await notify(`Diolog release ${r.id} is not in the public log`, `Release ${r.id} is not in Sigstore's public log: ${unlogged}. It will not be accepted, however long it waits, until Diolog enters it in the log where everyone can see it.`);
        }
        continue;
      }
      if (existing.state === 'pending' && !existing.loggedAt) {
        // It has just appeared in the log: the delay runs from now, and the administrators get a fresh notice to veto on.
        await store.put({ ...existing, loggedAt: now(), lastNoticeAt: now() });
        report.loggedNow = (report.loggedNow || 0) + 1;
        const l = links(r.id);
        const when = mode === 'delayed' ? `It will be accepted on ${new Date(now() + delayMs).toISOString().slice(0, 10)} unless you veto it.` : 'It will not be accepted until you accept it.';
        await notify(`Diolog release ${r.id} is now in Sigstore's public log`, `Release ${r.id} is now in the public log, so your wait on it starts today. ${when}\nVeto: ${l.veto}\nAccept now: ${l.accept}`);
        continue;
      }
      if (existing.state === 'pending' && mode === 'delayed' && feed.fresh && now() >= existing.loggedAt + delayMs) {
        await accept(existing, r, feed.revoked, `after ${delayDays} days without a veto`);
        report.accepted++;
      } else if (existing.state === 'pending' && now() >= (existing.lastNoticeAt || existing.firstSeenAt) + REMIND_DAYS * DAY_MS) {
        // Still waiting: the earlier links expire, so a reminder carries fresh ones.
        await store.put({ ...existing, lastNoticeAt: now() });
        const l = links(r.id);
        await notify(`Diolog release ${r.id} is still waiting`, `Release ${r.id} has waited since ${new Date(existing.loggedAt || existing.firstSeenAt).toISOString().slice(0, 10)}.\nVeto: ${l.veto}\nAccept now: ${l.accept}`);
      }
    }
    // Revocation is checked against the key policy itself, so a release the table never recorded (the one installed
    // with the template) is removed too.
    const accepted = (await store.list()).filter(i => i.state === 'accepted' && isRelease(i));
    const revokedSids = new Set(feed.revoked.map(sidFor));
    const inPolicy = JSON.parse(await kms.getPolicy()).Statement.filter(st => revokedSids.has(st.Sid));
    if (inPolicy.length || accepted.some(i => feed.revoked.includes(i.id))) {
      for (const i of accepted.filter(a => feed.revoked.includes(a.id))) await store.put({ ...i, state: 'revoked' });
      await writePolicy(accepted.filter(a => !feed.revoked.includes(a.id)), feed.revoked);
      report.revoked++;
    }
    await reviewTrust(report);
    return report;
  }

  async function link({ release, trust, action, expires, sig }) {
    if (trust !== undefined) {
      if (!/^[0-9a-f]{64}$/.test(String(trust)) || (action !== 'veto' && action !== 'accept')) return { status: 400, text: 'That link is not valid.' };
      const want = linkSignature(secret, `trust:${trust}`, action, expires);
      const given = Buffer.from(String(sig || ''), 'utf8');
      if (given.length !== want.length || !crypto.timingSafeEqual(given, Buffer.from(want, 'utf8'))) return { status: 403, text: 'That link is not valid.' };
      if (!(Number(expires) > now())) return { status: 410, text: 'That link has expired. The next notice carries a new one.' };
      const item = await store.get(trustId(trust));
      if (!item) return { status: 404, text: 'Those settings are not known here.' };
      if (item.state !== 'pending') return { status: 409, text: `Those settings are ${item.state}.` };
      const live = await store.get(TRUST_PROPOSAL);
      if (action === 'accept' && (!live || live.digest !== item.digest)) return { status: 409, text: 'Diolog has since proposed other settings; accept those from the newer notice.' };
      if (action === 'veto') {
        await store.put({ ...item, state: 'vetoed', vetoedAt: now() });
        return { status: 200, text: 'Those settings are vetoed; your cell keeps the ones it has.' };
      }
      await acceptTrust(item);
      return { status: 200, text: 'Those settings are accepted.' };
    }
    if (!RELEASE_ID.test(String(release)) || (action !== 'veto' && action !== 'accept')) return { status: 400, text: 'That link is not valid.' };
    const expected = linkSignature(secret, release, action, expires);
    const given = Buffer.from(String(sig || ''), 'utf8');
    if (given.length !== expected.length || !crypto.timingSafeEqual(given, Buffer.from(expected, 'utf8'))) return { status: 403, text: 'That link is not valid.' };
    if (!(Number(expires) > now())) return { status: 410, text: 'That link has expired. The next notice carries a new one.' };
    const item = await store.get(release);
    if (!item) return { status: 404, text: 'That release is not known here.' };
    if (action === 'veto') {
      if (item.state === 'accepted') return { status: 409, text: 'That release was already accepted; revoke it in your key policy or contact Diolog.' };
      await store.put({ ...item, state: 'vetoed', vetoedAt: now() });
      await notify(`Diolog release ${release} vetoed`, `Release ${release} will not read your content.`);
      return { status: 200, text: `Release ${release} is vetoed.` };
    }
    if (item.state !== 'pending') return { status: 409, text: `Release ${release} is ${item.state}.` };
    const { revoked, fresh, releases } = await currentFeed();
    if (!fresh) return { status: 409, text: 'The release feed is stale; nothing can be accepted until a fresh one arrives.' };
    if (revoked.includes(release)) return { status: 409, text: `Release ${release} has been revoked.` };
    const offered = releases.find(x => String(x.id) === String(release));
    if (!offered) return { status: 409, text: `Release ${release} is no longer in Diolog's feed.` };
    const changed = changedSinceFirstSeen(offered, item);
    if (changed) {
      await store.put({ ...item, state: 'conflicting', conflict: changed, conflictAt: now() });
      await notify(`Diolog release ${release} changed under its own id`, `An administrator's link could not accept release ${release}: ${changed}. It is refused and will not be accepted, whatever a later feed says.`);
      return { status: 409, text: `Release ${release} changed under its own id: ${changed}. It cannot be accepted.` };
    }
    const unlogged = notInPublicLog(offered, item);
    if (unlogged) return { status: 409, text: `Release ${release} is not in Sigstore's public log: ${unlogged}. It cannot be accepted.` };
    await accept(item, offered, revoked, 'accepted by an administrator');
    return { status: 200, text: `Release ${release} is accepted.` };
  }

  /**
   * Install (the template's custom resource, on create and on update): writes the company's binding from its own stack,
   * signs it with the settings key, checks the signature, and admits the release the template names, since deploying the
   * template is the company's acceptance of it. Every accepted release's statement is rewritten with this binding's
   * PCR15. Returns the signed binding, which the company gives Diolog for its cell's node to boot with.
   */
  async function install({ account, cellId, contentKeyArn, settingsKeyArn, idpIssuer, idpClientId, idpHostedDomain, acceptorUrl, initialRelease: r }) {
    if (!RELEASE_ID.test(String(r && r.id)) || !PCR.test(String(r.pcr4)) || !PCR.test(String(r.pcr12))) throw new Error('the initial release needs an id and hex PCR4 and PCR12');
    // The release the template names is checked against the public log exactly as any other is: installing is the
    // company's acceptance of it, and the company accepts nothing Diolog has not shown the world (plan 2.2).
    const initial = recordOf(r);
    const unlogged = notInPublicLog(r, initial);
    if (unlogged) throw new Error(`the initial release ${r.id} is not in Sigstore's public log: ${unlogged}`);
    const publicKey = await signer.publicKey();
    const b = { v: '1', account: String(account), cell: String(cellId), contentKey: String(contentKeyArn), settingsKey: String(settingsKeyArn),
      settingsPublicKey: Buffer.from(publicKey).toString('base64'), idpIssuer: String(idpIssuer), idpClientId: String(idpClientId), idpHostedDomain: String(idpHostedDomain || ''),
      acceptorUrl: String(acceptorUrl) };
    const message = bindingMessage(b);
    const signature = Buffer.from(await signer.sign(message));
    const key = crypto.createPublicKey({ key: Buffer.from(publicKey), format: 'der', type: 'spki' });
    if (key.asymmetricKeyDetails?.namedCurve !== 'secp384r1') throw new Error('the settings key is not an ECC P-384 key');
    if (!crypto.verify('sha384', message, key, signature)) throw new Error('the settings key did not sign the binding');
    await store.put({ id: BINDING, binding: b, signature: signature.toString('base64'), signedAt: now() });
    // The template's release is admitted only the first time the install sees it. On a stack update it may since have
    // been vetoed or revoked, and a redeploy must never bring it back.
    const existing = await store.get(r.id);
    if (!existing) {
      await store.put({ ...initial, firstSeenAt: now(), loggedAt: now(), state: 'accepted', acceptedAt: now(), acceptedBy: 'installed with the template' });
    }
    const rows = (await store.list()).filter(isRelease);
    const live = await writePolicy(rows.filter(i => i.state === 'accepted'), rows.filter(i => i.state === 'revoked').map(i => i.id));
    await notify(`Diolog cell ${b.cell} installed`, `Your content key may be read only by a node bound to your account ${b.account} and running one of: ${live.join(', ')}.`);
    return { binding: b, signature: signature.toString('base64'), signedBinding: Buffer.from(JSON.stringify({ binding: b, signature: signature.toString('base64') })).toString('base64') };
  }


  /**
   * Each call on the content key that CloudTrail records in the company's account (the template's KeyUse rule). The
   * expected ones pass silently: Decrypt and GenerateDataKey from Diolog's account, which its key policy allows only to
   * the cell's node with an accepted release's attestation; the control plane reading the policy; and this acceptor
   * reading and writing it. Anything else that uses or changes the key is told to the administrators, at most a few an
   * hour. Requests Diolog's principals make and the policy refuses are recorded only in Diolog's account (KMS's logging
   * guide), so they cannot be seen here.
   */
  async function keyUse(detail) {
    const b = await binding();
    const who = (detail && detail.userIdentity) || {};
    const name = String((detail && detail.eventName) || '');
    const account = String(who.accountId || '');
    const arn = String(who.arn || '');
    const failed = Boolean(detail && detail.errorCode);
    const fromDiolog = account === diologAccount;
    const nodeUse = fromDiolog && KEY_CRYPTO_EVENTS.includes(name) && !failed;
    const expected = nodeUse
      || (fromDiolog && ['GetKeyPolicy', 'DescribeKey'].includes(name) && !failed)
      || (arn.startsWith(`arn:aws:sts::${b.account}:assumed-role/${acceptorRoleName}/`) && ['GetKeyPolicy', 'PutKeyPolicy'].includes(name))
      || (account === b.account && KEY_READ_EVENTS.includes(name));
    const state = (await store.get(KEY_USE_STATE)) || { id: KEY_USE_STATE };
    const hour = Math.floor(now() / 3600000);
    if (nodeUse) state.lastNodeUseAt = now();
    if (expected) { await store.put(state); return { expected: true }; }
    if (state.hour !== hour) { state.hour = hour; state.noticed = 0; }
    state.noticed = (state.noticed || 0) + 1;
    await store.put(state);
    const by = arn || `${who.type || 'a principal'} in account ${account || 'unknown'}${who.principalId ? ` (${who.principalId})` : ''}`;
    if (state.noticed <= KEY_NOTICES_PER_HOUR) {
      await notify(`Diolog cell ${b.cell}: your content key was used unexpectedly`,
        `${name}${failed ? ` (refused: ${detail.errorCode})` : ''} on your content key by ${by}, from ${(detail && detail.sourceIPAddress) || 'an unknown address'}, at ${(detail && detail.eventTime) || 'an unknown time'}. Neither your acceptor nor Diolog's attested node made it. CloudTrail event ${(detail && detail.eventID) || ''}.`);
    } else if (state.noticed === KEY_NOTICES_PER_HOUR + 1) {
      await notify(`Diolog cell ${b.cell}: more unexpected uses of your content key`, `More than ${KEY_NOTICES_PER_HOUR} unexpected uses this hour; the rest are in your CloudTrail. You will be told again from the next hour.`);
    }
    return { expected: false };
  }

  /** A change to the account's trails that could stop the key's use being recorded (the template's TrailWatch rule). */
  async function trailChange(detail) {
    const b = await binding();
    const name = String((detail && detail.eventName) || '');
    const who = (detail && detail.userIdentity) || {};
    const trail = ((detail && detail.requestParameters) || {}).name || 'a trail';
    await notify(`Diolog cell ${b.cell}: CloudTrail was changed`, `${name} on ${trail} by ${who.arn || who.accountId || 'an unknown principal'} at ${(detail && detail.eventTime) || 'an unknown time'}. Your acceptor learns of uses of your content key from CloudTrail; while it is not logging, those uses go unseen.`);
    return { notified: true };
  }

  /**
   * The daily check that the template's own trail is still logging, and still recording every management event,
   * read-only ones and KMS's included (none when the company kept its existing trail). A trail can log while its
   * selectors leave out exactly the calls this watch needs: write-only, KMS excluded, or advanced selectors that narrow
   * management events.
   */
  async function trailCheck(report) {
    if (!trailStatus) return;
    let problem = null;
    try {
      const t = await trailStatus();
      if (t.isLogging !== true) problem = 'is not logging';
      else if (!recordsAllManagementEvents(t)) problem = 'no longer records every management event, read-only and KMS included';
    } catch (e) { problem = `cannot be read (${e instanceof Error ? e.message : String(e)})`; }
    if (problem) {
      const b = await binding();
      await notify(`Diolog cell ${b.cell}: CloudTrail is not recording your key's use`, `The trail your Diolog template made ${problem}, so uses of your content key are not all being recorded or checked. Restore it in CloudTrail.`);
      report.trailNotLogging = true;
    }
  }

  /**
   * The hourly look at the live cell from the company's side. probeOrigin(nonceHex, { t, sig }) returns the node's
   * document and the certificate it served on that connection; the request is signed with the company's settings key
   * (apps/key-broker/src/attest.ts requestMessage), the only requests the node answers. Administrators are told when
   * the check fails, again each day it stays failing, and when it passes again.
   */
  async function probe() {
    if (!probeOrigin) return { skipped: 'the cell has no origin to ask' };
    const b = await binding();
    const nonce = crypto.randomBytes(32);
    let outcome;
    try {
      const t = now();
      const sig = Buffer.from(await signer.sign(Buffer.from(`diolog-attest-request-v1:${b.cell}:${nonce.toString('hex')}:${t}`))).toString('base64url');
      const seen = await probeOrigin(nonce.toString('hex'), { t, sig });
      const doc = verifyNitroAttestation(seen.document, { rootFingerprint256: nitroRootFingerprint256, now: now() });
      if (!doc.nonce || doc.nonce.length !== nonce.length || !crypto.timingSafeEqual(doc.nonce, nonce)) throw new Error("the document is not over this check's nonce");
      if (doc.timestamp < now() - PROBE_FRESH_MS || doc.timestamp > now() + 60000) throw new Error(`the document was made at ${new Date(doc.timestamp).toISOString()}, not just now`);
      let said = null;
      try { said = doc.userData ? JSON.parse(doc.userData.toString('utf8')) : null; } catch { said = null; }
      const keys = said && typeof said === 'object' ? Object.keys(said).sort().join(',') : '';
      if (!said || (keys !== 'cell,origin,v' && keys !== 'acme,acmeKey,cell,origin,v') || said.v !== '1' || said.cell !== b.cell || said.origin !== spkiSha256(seen.servedCertificate)) {
        throw new Error('the document does not name this cell and the certificate the node served');
      }
      if ('acme' in said && (!ACME_ACCOUNT.test(String(said.acme)) || !/^[A-Za-z0-9_-]{43}$/.test(String(said.acmeKey)))) throw new Error("the document's ACME account is not a Let's Encrypt account for a key it names");
      const want = { 'kms:RecipientAttestation:NitroTPMPCR4': doc.pcrs[4], 'kms:RecipientAttestation:NitroTPMPCR12': doc.pcrs[12], 'kms:RecipientAttestation:NitroTPMPCR15': doc.pcrs[15] };
      const statements = JSON.parse(await kms.getPolicy()).Statement;
      const match = statements.find(st => st.Effect === 'Allow' && String(st.Sid || '').startsWith(SID_PREFIX) && st.Principal && st.Principal.AWS === nodeRoleArn &&
        Object.entries(want).every(([k, v]) => v && String(((st.Condition || {}).StringEqualsIgnoreCase || {})[k] || '').toLowerCase() === v));
      if (!match) throw new Error(`the node reports PCR4 ${String(doc.pcrs[4]).slice(0, 12)}, PCR12 ${String(doc.pcrs[12]).slice(0, 12)} and PCR15 ${String(doc.pcrs[15]).slice(0, 12)}, which no release your key accepts names`);
      // A company's own domain (C-014): its CAA records must pin issuance to the account this attested node holds.
      const current = await store.get(TRUST_CURRENT);
      const ownHosts = current && current.trust ? [...new Set([].concat(current.trust['app:ownDomain.web'] || [], current.trust['app:ownDomain.api'] || []))] : [];
      if (ownHosts.length) {
        if (!said.acme) throw new Error('the node has not registered its own ACME account yet, so no CAA record can name it');
        if (!resolveCaa) throw new Error('the acceptor cannot read CAA records');
        for (const host of ownHosts) {
          const problem = caaProblem(await resolveCaa(host), said.acme);
          if (problem) throw new Error(`${host}: ${problem}. Its CAA record must be: 0 issue "letsencrypt.org; accounturi=${said.acme}; validationmethods=http-01"`);
        }
      }
      outcome = { ok: true, release: match.Sid.slice(SID_PREFIX.length), ...(said.acme ? { acmeAccount: said.acme, acmeKey: said.acmeKey } : {}) };
    } catch (e) {
      outcome = { ok: false, error: e instanceof Error ? e.message : String(e) };
    }
    const last = await store.get(PROBE_STATE);
    const failingSince = outcome.ok ? null : (last && !last.ok && last.failingSince) || now();
    let lastNoticeAt = (last && last.lastNoticeAt) || 0;
    if (!outcome.ok && (!last || last.ok || now() - lastNoticeAt >= DAY_MS)) {
      await notify(`Diolog cell ${b.cell}: the live node did not prove itself`, `Your acceptor asked the cell's node for a fresh attestation and it failed: ${outcome.error}. Failing since ${new Date(failingSince).toISOString()}. Your key still opens only for a node whose measurements you accepted; this says the running cell could not show it is one.`);
      lastNoticeAt = now();
    } else if (outcome.ok && last && !last.ok) {
      await notify(`Diolog cell ${b.cell}: the live node proves itself again`, `The cell's node attested to release ${outcome.release} and your binding, with the certificate it serves.`);
      lastNoticeAt = now();
    }
    await store.put({ id: PROBE_STATE, ...outcome, at: now(), failingSince, lastNoticeAt });
    return outcome;
  }

  return { daily, link, install, currentTrust, probe, keyUse, trailChange };
}

/** The Lambda handler, wired to the company account's own table, key, topic and secret. */
async function handler(event) {
  const { KMSClient, GetKeyPolicyCommand, PutKeyPolicyCommand, GetPublicKeyCommand, SignCommand } = require('@aws-sdk/client-kms');
  const { DynamoDBClient, GetItemCommand, PutItemCommand, ScanCommand } = require('@aws-sdk/client-dynamodb');
  const { SNSClient, PublishCommand } = require('@aws-sdk/client-sns');
  const { SecretsManagerClient, GetSecretValueCommand } = require('@aws-sdk/client-secrets-manager');
  const { CloudTrailClient, GetTrailStatusCommand, GetEventSelectorsCommand } = require('@aws-sdk/client-cloudtrail');
  const env = process.env;
  const kmsc = new KMSClient({}), ddb = new DynamoDBClient({}), sns = new SNSClient({}), sm = new SecretsManagerClient({});
  const toItem = o => ({ id: { S: o.id }, data: { S: JSON.stringify(o) } });
  const fromItem = i => (i ? JSON.parse(i.data.S) : null);
  const secret = (await sm.send(new GetSecretValueCommand({ SecretId: env.LINK_SECRET_ARN }))).SecretString;
  const acceptor = createAcceptor({
    store: {
      get: async id => fromItem((await ddb.send(new GetItemCommand({ TableName: env.TABLE, Key: { id: { S: id } }, ConsistentRead: true }))).Item),
      put: async o => { await ddb.send(new PutItemCommand({ TableName: env.TABLE, Item: toItem(o) })); },
      list: async () => ((await ddb.send(new ScanCommand({ TableName: env.TABLE, ConsistentRead: true }))).Items || []).map(fromItem),
    },
    kms: {
      getPolicy: async () => (await kmsc.send(new GetKeyPolicyCommand({ KeyId: env.KEY_ID, PolicyName: 'default' }))).Policy,
      putPolicy: async doc => { await kmsc.send(new PutKeyPolicyCommand({ KeyId: env.KEY_ID, PolicyName: 'default', Policy: doc })); },
    },
    signer: {
      publicKey: async () => (await kmsc.send(new GetPublicKeyCommand({ KeyId: env.SETTINGS_KEY_ID }))).PublicKey,
      sign: async message => (await kmsc.send(new SignCommand({ KeyId: env.SETTINGS_KEY_ID, Message: message, MessageType: 'RAW', SigningAlgorithm: 'ECDSA_SHA_384' }))).Signature,
    },
    notify: async (subject, text) => { await sns.send(new PublishCommand({ TopicArn: env.TOPIC, Subject: subject.slice(0, 99), Message: text })); },
    fetchTrust: async () => {
      const base = env.FEED_URL.replace(/feed\.json$/, '');
      const url = `${base}cells/${env.CELL_ID}/trust.json`;
      const r = await fetch(url, { redirect: 'error', signal: AbortSignal.timeout(20000) });
      if (r.status === 404) return null;
      if (!r.ok) throw new Error(`${url} answered ${r.status}`);
      const s = await fetch(`${url}.sig`, { redirect: 'error', signal: AbortSignal.timeout(20000) });
      if (!s.ok) throw new Error(`${url}.sig answered ${s.status}`);
      return { body: await r.text(), signature: await s.text() };
    },
    diologSettingsKeyPem: env.DIOLOG_SETTINGS_KEY,
    diologAccount: env.DIOLOG_ACCOUNT, acceptorRoleName: env.ACCEPTOR_ROLE_NAME,
    // CAA over DNS-over-HTTPS (RFC 8484 JSON form), from the company's own account, never through Diolog.
    resolveCaa: async host => {
      const r = await fetch(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(host)}&type=CAA`, { headers: { accept: 'application/dns-json' }, redirect: 'error', signal: AbortSignal.timeout(10000) });
      if (!r.ok) throw new Error(`the DNS lookup for ${host} answered ${r.status}`);
      const body = await r.json();
      if (body.Status !== 0 && body.Status !== 3) throw new Error(`the DNS lookup for ${host} failed (status ${body.Status})`);
      return (body.Answer || []).filter(a => a.type === 257).map(a => {
        const m = /^(\d+)\s+(\S+)\s+"(.*)"$/.exec(String(a.data));
        return m ? { flags: Number(m[1]), tag: m[2], value: m[3] } : { flags: 0, tag: 'unreadable', value: String(a.data) };
      });
    },
    trailStatus: env.TRAIL_NAME ? async () => {
      const ct = new CloudTrailClient({});
      const selectors = await ct.send(new GetEventSelectorsCommand({ TrailName: env.TRAIL_NAME }));
      return { isLogging: (await ct.send(new GetTrailStatusCommand({ Name: env.TRAIL_NAME }))).IsLogging, eventSelectors: selectors.EventSelectors, advancedEventSelectors: selectors.AdvancedEventSelectors };
    } : undefined,
    // The cell's node at its own address (ORIGIN_HOST), with the company hostname its certificate names (ORIGIN_SERVER_NAME).
    probeOrigin: env.ORIGIN_HOST ? (nonceHex, request) => new Promise((resolve, reject) => {
      const https = require('node:https');
      const req = https.request({ host: env.ORIGIN_HOST, port: 8443, servername: env.ORIGIN_SERVER_NAME, path: `/attest?nonce=${nonceHex}&t=${request.t}&sig=${request.sig}`, method: 'GET',
        headers: { host: env.ORIGIN_SERVER_NAME }, timeout: 15000, agent: false }, res => {
        const servedCertificate = res.socket.getPeerCertificate().raw;
        const chunks = [];
        let size = 0;
        res.on('data', c => { size += c.length; if (size > 65536) req.destroy(new Error('the answer is over 64 KiB')); else chunks.push(c); });
        res.on('end', () => (res.statusCode === 200 ? resolve({ document: Buffer.concat(chunks), servedCertificate }) : reject(new Error(`the node answered ${res.statusCode}: ${Buffer.concat(chunks).toString('utf8').slice(0, 200)}`))));
      });
      req.on('timeout', () => req.destroy(new Error('the node did not answer in 15 seconds')));
      req.on('error', e => reject(new Error(`the node could not be reached: ${e.message}`)));
      req.end();
    }) : undefined,
    fetchFeed: async () => {
      const get = async url => { const r = await fetch(url, { redirect: 'error', signal: AbortSignal.timeout(20000) }); if (!r.ok) throw new Error(`${url} answered ${r.status}`); return r.text(); };
      const base = env.FEED_URL.replace(/feed\.json$/, '');
      return { body: await get(env.FEED_URL), signature: await get(`${env.FEED_URL}.sig`), freshness: await get(`${base}freshness.json`), freshnessSignature: await get(`${base}freshness.json.sig`) };
    },
    secret, publicKeyPem: env.FEED_PUBLIC_KEY, freshnessKeyPem: env.FRESHNESS_PUBLIC_KEY, rekorKeyPem: env.REKOR_PUBLIC_KEY, nodeRoleArn: env.NODE_ROLE_ARN, mode: env.MODE, delayDays: env.DELAY_DAYS,
    // The function's own URL: the schedule passes it in its event (a function's environment cannot name its own URL),
    // and a link click arrives on it.
    linkBase: (event && event.linkBase) || (event && event.requestContext ? `https://${event.requestContext.domainName}/` : ''),
  });
  if (event && event.RequestType && event.ResponseURL) return customResource(event, acceptor);
  if (event && event.probe === true) return acceptor.probe();
  // CloudTrail through EventBridge: only the template's rules may invoke the function this way (their permissions).
  if (event && event['detail-type'] === 'AWS API Call via CloudTrail' && event.source === 'aws.kms') return acceptor.keyUse(event.detail);
  if (event && event['detail-type'] === 'AWS API Call via CloudTrail' && event.source === 'aws.cloudtrail') return acceptor.trailChange(event.detail);
  if (event && event.requestContext && event.requestContext.http) {
    const q = event.queryStringParameters || {};
    if (q.trust === 'current') {
      const c = await acceptor.currentTrust();
      return { statusCode: c.status, headers: { 'content-type': 'application/json', 'cache-control': 'no-store' }, body: JSON.stringify(c.json) };
    }
    const r = await acceptor.link(q);
    return { statusCode: r.status, headers: { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' }, body: r.text };
  }
  return acceptor.daily();
}

/** CloudFormation's custom resource protocol: do the install, then PUT the outcome to the presigned response URL. */
async function customResource(event, acceptor) {
  const p = event.ResourceProperties || {};
  let status = 'SUCCESS', reason = '', data = {};
  try {
    if (event.RequestType !== 'Delete') {
      const out = await acceptor.install({ account: p.Account, cellId: p.CellId, contentKeyArn: p.ContentKeyArn, settingsKeyArn: p.SettingsKeyArn,
        idpIssuer: p.IdpIssuer, idpClientId: p.IdpClientId, idpHostedDomain: p.IdpHostedDomain, acceptorUrl: p.AcceptorUrl, initialRelease: p.InitialRelease });
      data = { SignedBinding: out.signedBinding };
    }
  } catch (e) {
    status = 'FAILED';
    reason = (e instanceof Error ? e.message : String(e)).slice(0, 500);
  }
  const body = JSON.stringify({ Status: status, Reason: reason || 'see the acceptor log', PhysicalResourceId: `diolog-install-${p.CellId || 'cell'}`, StackId: event.StackId, RequestId: event.RequestId, LogicalResourceId: event.LogicalResourceId, Data: data });
  const res = await fetch(event.ResponseURL, { method: 'PUT', headers: { 'content-type': '' }, body, signal: AbortSignal.timeout(20000) });
  if (!res.ok) throw new Error(`CloudFormation's response URL answered ${res.status}`);
  return { status };
}

module.exports = { createAcceptor, caaProblem, verifyNitroAttestation, cborDecode, cborEncode, spkiSha256, NITRO_ROOT_SHA256, verifyFeed, verifyFreshness, verifyTrustProposal, trustSigningMessage, trustCurrentMessage, linkSignature, releaseStatement, releaseLogStatement, verifyRekorEntry, verifyReleaseEntry, rootFromInclusionProof, sidFor, canonicalBinding, bindingMessage, bindingPcr15, customResource, handler };
