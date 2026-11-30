#!/usr/bin/env node
/**
 * Checks one published trust-path bundle from outside it (plan 2.4, decision 2026-11-30-cells-trust-path-source). This
 * file sits at the top of the public repository, not in a release's directory, and imports nothing from the bundle: it
 * carries its own copy of the Rekor checks and of the two statements' byte forms, and it takes Rekor's log key and
 * Diolog's release key from paths the reader gives it. So a bundle cannot supply the code or the keys that judge it.
 *
 *   node verify-bundle.mjs --bundle <dir> --rekor-key <pem> --release-key <pem> [--computed <pcr_measurements.json>]
 *
 * verify-bundle.sh beside it checks the manifest's hashes with sha256sum, recomputes the PCRs where
 * nitro-tpm-pcr-compute is installed, and runs this. Exit 0 when every check passed, 3 when they all passed but the
 * export's entry is not in the public log yet, and 1 for anything else: a failed check, or a bundle this cannot read.
 * The script treats every status other than those three as a failure, so a verifier that did not finish verifies
 * nothing.
 */
import crypto from 'node:crypto';
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import path from 'node:path';

const MANIFEST = 'MANIFEST.sha256';
const STATEMENT = 'trust-path-export.json';
const ENTRY = 'trust-path-export.rekor.json';
// The manifest cannot hash itself, the statement fixes the manifest, and the entry is over the statement, so these
// three are the only files outside the manifest. Everything else in the bundle must be listed in it.
const OUTSIDE_MANIFEST = new Set([MANIFEST, STATEMENT, ENTRY]);

const flag = (name) => { const i = process.argv.indexOf(name); return i > 0 ? process.argv[i + 1] ?? null : null; };
const dir = flag('--bundle');
const rekorKeyFile = flag('--rekor-key');
const releaseKeyFile = flag('--release-key');
const computedFile = flag('--computed');
if (!dir || !rekorKeyFile || !releaseKeyFile) {
  process.stderr.write('verify-bundle: usage: node verify-bundle.mjs --bundle <dir> --rekor-key <pem> --release-key <pem> [--computed <pcrs.json>]\n');
  process.exit(64);
}

let rc = 0;
let unpublished = false;
const ok = (what, how) => console.log(`${what}: OK, ${how}`);
const failed = (what, why) => { console.log(`${what}: FAILED, ${why}`); rc = 1; };
const read = (name) => readFileSync(path.join(dir, name));
const sha256 = (...parts) => crypto.createHash('sha256').update(Buffer.concat(parts)).digest();
const hex = (data) => crypto.createHash('sha256').update(data).digest('hex');

/** RFC 9162 2.1.3.2: the root a leaf and its audit path reach. */
function rootFromInclusionProof(index, treeSize, leaf, audit) {
  if (!(Number.isSafeInteger(index) && Number.isSafeInteger(treeSize) && index >= 0 && index < treeSize)) throw new Error("the proof's index is not inside its tree");
  let fn = BigInt(index), sn = BigInt(treeSize - 1), r = sha256(Buffer.from([0]), leaf);
  for (const p of audit) {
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

/** A signed note's size and root, after checking its signature by the log's key. */
function checkpoint(note, rekorKey) {
  const split = note.indexOf('\n\n');
  if (split < 0) throw new Error('the checkpoint is not a signed note');
  const text = note.slice(0, split + 1);
  const lines = text.split('\n');
  if (lines.length < 4 || !/^\d+$/.test(lines[1])) throw new Error('the checkpoint does not name a size and a root');
  const origin = lines[0];
  const signed = note.slice(split + 2).split('\n').filter(Boolean).some((line) => {
    const m = /^— (\S+) ([A-Za-z0-9+/=]+)$/.exec(line);
    if (!m || !origin.startsWith(m[1])) return false;
    const raw = Buffer.from(m[2], 'base64');
    return raw.length > 4 && crypto.verify('sha256', Buffer.from(text, 'utf8'), rekorKey, raw.subarray(4));
  });
  if (!signed) throw new Error("the checkpoint is not signed by the log's key");
  return { size: Number(lines[1]), root: Buffer.from(lines[2], 'base64') };
}

/** The entry in the log: Rekor's signed timestamp over it, its inclusion proof, and a checkpoint naming that root. */
function verifyRekorEntry(entry, rekorKey) {
  const fields = { body: entry.body, integratedTime: entry.integratedTime, logID: entry.logID, logIndex: entry.logIndex };
  const set = Buffer.from(JSON.stringify(Object.fromEntries(Object.keys(fields).sort().map((k) => [k, fields[k]]))), 'utf8');
  if (!crypto.verify('sha256', set, rekorKey, Buffer.from(entry.verification.signedEntryTimestamp, 'base64'))) throw new Error("the entry's signed timestamp is not Rekor's");
  const proof = entry.verification.inclusionProof;
  const body = Buffer.from(entry.body, 'base64');
  const root = rootFromInclusionProof(proof.logIndex, proof.treeSize, body, proof.hashes.map((h) => Buffer.from(h, 'hex')));
  if (!root.equals(Buffer.from(proof.rootHash, 'hex'))) throw new Error('the inclusion proof does not reach its root');
  const cp = checkpoint(proof.checkpoint, rekorKey);
  if (cp.size !== proof.treeSize || !cp.root.equals(root)) throw new Error("the checkpoint does not name the proof's root and size");
  return JSON.parse(body.toString('utf8'));
}

/** The entry is a hashedrekord over these exact bytes, signed by Diolog's release key. */
function verifyEntryOver(entry, statement, rekorKey, releaseKey) {
  const body = verifyRekorEntry(entry, rekorKey);
  if (body.kind !== 'hashedrekord') throw new Error('the entry is not a hashedrekord');
  const hash = body.spec?.data?.hash;
  if (hash?.algorithm !== 'sha256' || hash.value !== hex(statement)) throw new Error('the entry is not over these bytes');
  const named = crypto.createPublicKey(Buffer.from(String(body.spec?.signature?.publicKey?.content ?? ''), 'base64').toString('utf8'));
  const der = (k) => k.export({ type: 'spki', format: 'der' });
  if (!der(named).equals(der(releaseKey))) throw new Error('the entry is not signed by the release key you gave');
  if (!crypto.verify('sha256', statement, releaseKey, Buffer.from(String(body.spec?.signature?.content ?? ''), 'base64'))) throw new Error("the signature over these bytes does not verify");
  return { logIndex: entry.logIndex, integratedTime: entry.integratedTime };
}

/** The release statement: what the log records about a release (keys sorted at every level, no spaces). */
function releaseStatement(r) {
  const images = Object.keys(r.images).sort().map((k) => `${JSON.stringify(k)}:${JSON.stringify(r.images[k])}`).join(',');
  return Buffer.from(`{"id":${JSON.stringify(r.id)},"images":{${images}},"kind":"diolog-cell-release","pcr12":${JSON.stringify(r.pcr12)},"pcr4":${JSON.stringify(r.pcr4)},"source":${JSON.stringify(r.source)},"v":"1"}`, 'utf8');
}

/** The export statement: the release, the commit it was read at, and the manifest that fixes every published file. */
function exportStatement(r) {
  return Buffer.from(`{"commit":${JSON.stringify(r.commit)},"kind":"diolog-trust-path-export","manifestSha256":${JSON.stringify(r.manifestSha256)},"release":${JSON.stringify(r.release)},"v":"1"}`, 'utf8');
}

const links = [];
const files = (at = '.') => readdirSync(path.join(dir, at), { withFileTypes: true }).flatMap((e) => {
  const rel = at === '.' ? e.name : path.join(at, e.name);
  // A symlink in a bundle points at a file the manifest never hashed, so it is refused rather than followed. Nothing
  // here is ever require()d or import()ed: every file in the bundle is read as data.
  if (e.isSymbolicLink()) { links.push(rel); return []; }
  return e.isDirectory() ? files(rel) : [rel];
});

let rekorKey;
let releaseKey;
try {
  rekorKey = crypto.createPublicKey(readFileSync(rekorKeyFile));
  releaseKey = crypto.createPublicKey(readFileSync(releaseKeyFile));
  const print = (k) => hex(k.export({ type: 'spki', format: 'der' }));
  ok('keys', `you gave Rekor's log key with SPKI sha256 ${print(rekorKey)} and a release key with SPKI sha256 ${print(releaseKey)} — compare both with the publishers' own`);
} catch (error) {
  failed('keys', `could not read a key: ${error.message}`);
}

const present = files();
if (links.length) {
  failed('symlinks', `a published bundle holds no symlinks, and this one holds ${links.length}: ${links.slice(0, 5).join(', ')}`);
  process.exit(1);
}
ok('symlinks', `none: all ${present.length} files are files`);

let record;
try {
  record = JSON.parse(read('release.json').toString());
  if (!/^[a-z0-9][a-z0-9.-]{0,62}$/.test(String(record.id)) || !/^[0-9a-f]{40}$/.test(String(record.source))) throw new Error('it names no release id and source commit');
} catch (error) {
  failed('release.json', `cannot be read as this release's record: ${error.message}`);
  process.exit(1);
}
const want = { PCR4: String(record.pcr4).toLowerCase(), PCR12: String(record.pcr12).toLowerCase() };
const measurements = (doc, who) => {
  const out = {};
  for (const pcr of ['PCR4', 'PCR12']) {
    const v = String(doc?.Measurements?.[pcr] ?? '').toLowerCase();
    if (!/^([0-9a-f]{64}|[0-9a-f]{96})$/.test(v)) throw new Error(`${who} reports no ${pcr}`);
    out[pcr] = v;
  }
  return out;
};

// Every file in the bundle is in the manifest, bar the three that cannot be. An unlisted file is a published file
// nothing vouches for, so it fails this.
try {
  const lines = read(MANIFEST).toString().split('\n').filter(Boolean);
  const malformed = lines.filter((line) => !/^[0-9a-f]{64}  (.+)$/.test(line));
  if (malformed.length) throw new Error(`${malformed.length} line(s) are not a SHA-256 and a path: ${JSON.stringify(malformed[0].slice(0, 80))}`);
  const listed = new Set(lines.map((line) => /^[0-9a-f]{64}  (.+)$/.exec(line)[1]));
  const unlisted = present.filter((f) => !listed.has(f) && !OUTSIDE_MANIFEST.has(f));
  const missing = [...listed].filter((f) => !present.includes(f));
  if (unlisted.length || missing.length) {
    failed('manifest covers', [unlisted.length ? `${unlisted.length} file(s) in the bundle are not in the manifest: ${unlisted.slice(0, 5).join(', ')}` : '', missing.length ? `${missing.length} listed file(s) are absent: ${missing.slice(0, 5).join(', ')}` : ''].filter(Boolean).join('; '));
  } else {
    ok('manifest covers', `every one of the ${listed.size} published files, and nothing else is in the bundle`);
  }
} catch (error) {
  failed('manifest covers', error.message);
}

try {
  const reported = measurements(JSON.parse(read('pcr_measurements.json').toString()), 'pcr_measurements.json');
  const off = ['PCR4', 'PCR12'].filter((p) => reported[p] !== want[p]);
  if (off.length) failed('measurements', `pcr_measurements.json's ${off.join(' and ')} ${off.length > 1 ? 'are' : 'is'} not release.json's`);
  else ok('measurements', `the builder reported release.json's PCR4 ${want.PCR4.slice(0, 12)} and PCR12 ${want.PCR12.slice(0, 12)}`);
} catch (error) {
  failed('measurements', error.message);
}

if (computedFile) {
  try {
    const got = measurements(JSON.parse(readFileSync(computedFile).toString()), 'nitro-tpm-pcr-compute here');
    const off = ['PCR4', 'PCR12'].filter((p) => got[p] !== want[p]);
    if (off.length) failed('pcrs', `the ${off.join(' and ')} this UKI gives ${off.length > 1 ? 'are' : 'is'} not release.json's (${off.map((p) => `${p} ${got[p]}`).join(', ')})`);
    else ok('pcrs', `uki.efi gives release.json's PCR4 and PCR12 (${want.PCR4.slice(0, 12)}, ${want.PCR12.slice(0, 12)})`);
  } catch (error) {
    failed('pcrs', error.message);
  }
}

// The pins are published twice: at the root as the bundle's own file, and inside the export as the commit carried them.
try {
  const root = read('tools.json');
  const inSource = read('source/apps/infra/cells/image/builder/tools.json');
  if (!root.equals(inSource)) failed('pins', "tools.json is not the one source/apps/infra/cells/image/builder/tools.json carries");
  else ok('pins', `tools.json is the commit's own (sha256 ${hex(root).slice(0, 12)})`);
} catch (error) {
  failed('pins', error.message);
}

if (rekorKey && releaseKey) {
  try {
    const statement = releaseStatement({ id: record.id, pcr4: record.pcr4, pcr12: record.pcr12, source: record.source, images: record.images });
    const { logIndex, integratedTime } = verifyEntryOver(JSON.parse(read('rekor-entry.json').toString()), statement, rekorKey, releaseKey);
    ok('release entry', `index ${logIndex}, taken into the log ${new Date(integratedTime * 1000).toISOString()}, over this release's statement (sha256 ${hex(statement)})`);
  } catch (error) {
    failed('release entry', error.message);
  }

  try {
    const statement = exportStatement({ release: String(record.id), commit: String(record.source), manifestSha256: hex(read(MANIFEST)) });
    if (existsSync(path.join(dir, STATEMENT)) && !read(STATEMENT).equals(statement)) {
      failed('export entry', `${STATEMENT} is not the statement this bundle's release.json and ${MANIFEST} give`);
    } else if (!existsSync(path.join(dir, ENTRY))) {
      console.log(`export entry: NOT PUBLISHED, this bundle's ${ENTRY} is absent, so nothing in the public log says Diolog published these files for ${record.id}. The statement it would carry is ${statement.toString('utf8')}`);
      unpublished = true;
    } else {
      const { logIndex, integratedTime } = verifyEntryOver(JSON.parse(read(ENTRY).toString()), statement, rekorKey, releaseKey);
      ok('export entry', `index ${logIndex}, taken into the log ${new Date(integratedTime * 1000).toISOString()}, over ${MANIFEST}'s sha256 ${hex(read(MANIFEST)).slice(0, 12)} for ${record.id} at ${record.source.slice(0, 12)}`);
    }
  } catch (error) {
    failed('export entry', error.message);
  }
}

process.exit(rc ? 1 : unpublished ? 3 : 0);
