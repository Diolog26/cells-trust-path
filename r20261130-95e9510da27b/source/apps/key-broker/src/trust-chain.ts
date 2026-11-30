/**
 * The company's trust chain, for a company that holds its own key with no AWS account
 * (docs/decisions/2026-11-30-cells-held-binding.html). Its binding (v2) holds the founding admin roster: each admin's
 * P-256 device keys, which PCR15 measures. There is no settings key. Every later trust statement is a link in a chain
 * that starts at the binding:
 *
 *   { "v": "2", "chain": [ { "statement": <base64 JSON>, "signatures": [ { "device": "<admin>/<device>", "signature": <base64 DER> } ] }, ... ] }
 *
 * Statement i (sequence i) names the digest of the one before it (the binding's digest for the first) and is signed,
 * ECDSA P-256 over SHA-256, by at least one active device of the roster in force before it: the founding roster for the
 * first, otherwise the predecessor's `admins` (or the roster it inherited). A device a statement adds is active only from
 * 24 hours after that statement's signedAt, so a phone added in a hurry cannot sign until every admin has been told; a
 * device a statement leaves out stops counting at once. No statement may be dated more than five minutes ahead of the
 * holder's clock, so a new device cannot date its way past the wait. Diolog holds no device key, so it cannot extend
 * the chain, and so cannot add an admin.
 *
 * The chain's last statement carries the releases and the key check, as a v1 statement does, so the holder reads the
 * same fields whichever binding a cell has.
 *
 * It also carries the company's support grants (decision 2026-11-30-cells-support-grants): `supportGrants`, the whole
 * list in force, inherited when a statement leaves it out. A statement without a grant revokes it, and the holder's
 * floor keeps an older chain from bringing it back.
 */
import crypto, { type KeyObject } from 'node:crypto';
import type { AcceptedRelease } from './handoff.ts';
import type { TrustStatement } from './trust-statement.ts';

export const DEVICE_WAIT_MS = 24 * 60 * 60_000;
const FUTURE_SKEW_MS = 5 * 60_000;
const ID = /^[a-z0-9][a-z0-9-]{0,39}$/;
const PCR = /^[0-9a-f]{96}$/;

/**
 * A device: its Secure Enclave signing key, and the key-agreement key its recovery copy is sealed to (decision
 * 2026-11-30-cells-enrolment), a second P-256 key, never the signing one.
 */
export interface Device { id: string; publicKey: string; agreementKey?: string }
export interface Admin { id: string; devices: Device[] }
/**
 * A printed kit (decision 2026-11-30-cells-enrolment): the public halves of the two P-256 keys its paper holds, one the
 * kit's copy is sealed to and one that signs a recovery request. A kit signs nothing in the chain.
 */
export interface Kit { id: string; signingKey: string; agreementKey: string }

/** A binding v2's founding roster, as the node's binding carries it, and the kit it was enrolled with, if any. */
export interface BindingV2 { v: '2'; cell: string; admins: Admin[]; kits?: Kit[] }

/** The roster's shape, every key a P-256 public key, no admin or device named twice; throws on anything else. */
function p256(b64: unknown, what: string): KeyObject {
  let key: KeyObject;
  try {
    key = crypto.createPublicKey({ key: Buffer.from(String(b64), 'base64'), format: 'der', type: 'spki' });
  } catch {
    throw new Error(`${what} is not a public key`);
  }
  if (typeof b64 !== 'string' || key.asymmetricKeyType !== 'ec' || key.asymmetricKeyDetails?.namedCurve !== 'prime256v1') throw new Error(`${what} is not a P-256 key`);
  return key;
}

/** The kits' shape: at most two, each two distinct P-256 keys; throws on anything else. */
export function checkKits(kits: unknown, what: string): Kit[] {
  if (!Array.isArray(kits) || kits.length > 2) throw new Error(`${what}'s kits are not a list of at most two`);
  const ids = new Set<string>();
  for (const k of kits as Kit[]) {
    if (!k || typeof k.id !== 'string' || !ID.test(k.id) || Object.keys(k).sort().join() !== 'agreementKey,id,signingKey') throw new Error(`${what} has a kit that is not one`);
    if (ids.has(k.id)) throw new Error(`${what} names kit ${k.id} twice`);
    ids.add(k.id);
    p256(k.signingKey, `${what}: kit ${k.id}'s signing key`);
    p256(k.agreementKey, `${what}: kit ${k.id}'s agreement key`);
    if (k.signingKey === k.agreementKey) throw new Error(`${what}: kit ${k.id} uses one key to sign and to agree`);
  }
  return kits as Kit[];
}

export function checkRoster(admins: unknown, what: string): Admin[] {
  if (!Array.isArray(admins) || !admins.length) throw new Error(`${what} names no admin`);
  const seen = new Set<string>();
  for (const a of admins as Admin[]) {
    if (!a || typeof a.id !== 'string' || !ID.test(a.id) || !Array.isArray(a.devices) || !a.devices.length) throw new Error(`${what} has an admin that is not one`);
    if (seen.has(a.id)) throw new Error(`${what} names admin ${a.id} twice`);
    seen.add(a.id);
    const devices = new Set<string>();
    for (const d of a.devices) {
      if (!d || typeof d.id !== 'string' || !ID.test(d.id) || typeof d.publicKey !== 'string') throw new Error(`${what}: admin ${a.id} has a device that is not one`);
      if (d.agreementKey !== undefined) {
        p256(d.agreementKey, `${what}: ${a.id}/${d.id}'s agreement key`);
        if (d.agreementKey === d.publicKey) throw new Error(`${what}: ${a.id}/${d.id} uses one key to sign and to agree`);
      }
      if (devices.has(d.id)) throw new Error(`${what}: admin ${a.id} names device ${d.id} twice`);
      devices.add(d.id);
      let key: KeyObject;
      try {
        key = crypto.createPublicKey({ key: Buffer.from(d.publicKey, 'base64'), format: 'der', type: 'spki' });
      } catch {
        throw new Error(`${what}: ${a.id}/${d.id} is not a public key`);
      }
      if (key.asymmetricKeyType !== 'ec' || key.asymmetricKeyDetails?.namedCurve !== 'prime256v1') throw new Error(`${what}: ${a.id}/${d.id} is not a P-256 key`);
    }
  }
  return admins as Admin[];
}

/** The binding's digest, which the first statement names as its predecessor: SHA-256 over its canonical bytes. */
export function bindingDigest(canonicalBinding: Buffer): string {
  return crypto.createHash('sha256').update(canonicalBinding).digest('hex');
}

interface Link { statement: string; signatures: Array<{ device: string; signature: string }> }
interface Body extends TrustStatement { v: '2'; previous: string; admins?: Admin[]; kits?: Kit[]; region?: string; modelRegions?: string[]; trustDigest?: string; supportGrants?: SupportGrant[] }

/** What a grant opens; the API maps each to its routes (apps/api company-sign-in/support-grant.ts). */
export const SUPPORT_SURFACES = ['diagnostics', 'settings', 'portal', 'documents', 'chats', 'mail', 'audit'] as const;
export type SupportSurface = (typeof SUPPORT_SURFACES)[number];
/** A grant lasts at most this long from when it was issued (decision 2026-11-30-cells-support-grants). */
export const SUPPORT_GRANT_MAX_MS = 24 * 60 * 60_000;
const MAX_GRANTS = 20;

/** One admin's grant to named Diolog staff, each matched by their guest identity at the company's provider and their Diolog account. */
export interface SupportGrant {
  id: string;
  staff: Array<{ issuer: string; subject: string; account: string }>;
  surfaces: SupportSurface[];
  mode: 'read' | 'read-write';
  reason: string;
  issuedAt: string;
  expiresAt: string;
}

function checkGrants(grants: unknown, what: string, signedAt: number): SupportGrant[] {
  if (!Array.isArray(grants) || grants.length > MAX_GRANTS) throw new Error(`${what}'s supportGrants are not a list of at most ${MAX_GRANTS}`);
  const ids = new Set<string>();
  for (const g of grants as SupportGrant[]) {
    const bad = (why: string) => new Error(`${what}: support grant ${typeof g?.id === 'string' ? g.id : '?'} ${why}`);
    if (!g || typeof g.id !== 'string' || !ID.test(g.id)) throw bad('has no id');
    if (ids.has(g.id)) throw bad('is named twice');
    ids.add(g.id);
    if (!Array.isArray(g.staff) || !g.staff.length || g.staff.length > 10 || !g.staff.every((p) => p && typeof p.issuer === 'string' && /^https:\/\/[A-Za-z0-9.-]+(\/[A-Za-z0-9._~/-]*)?$/.test(p.issuer)
      && typeof p.subject === 'string' && /^[\x21-\x7e]{1,255}$/.test(p.subject) && typeof p.account === 'string' && /^[^@\s]{1,64}@diolog\.com\.au$/i.test(p.account))) {
      throw bad("does not name its staff by their company-provider identity and their Diolog account");
    }
    if (!Array.isArray(g.surfaces) || !g.surfaces.length || !g.surfaces.every((x) => (SUPPORT_SURFACES as readonly string[]).includes(x)) || new Set(g.surfaces).size !== g.surfaces.length) throw bad('opens no known surfaces');
    if (g.mode !== 'read' && g.mode !== 'read-write') throw bad('is neither read nor read-write');
    if (typeof g.reason !== 'string' || !/^[\x20-\x7e]{1,160}$/.test(g.reason)) throw bad('gives no reason');
    const from = Date.parse(g.issuedAt), to = Date.parse(g.expiresAt);
    if (typeof g.issuedAt !== 'string' || typeof g.expiresAt !== 'string' || Number.isNaN(from) || Number.isNaN(to) || to <= from) throw bad('has no valid issuedAt and expiresAt');
    if (from > signedAt + FUTURE_SKEW_MS) throw bad('is issued after the statement that carries it was signed');
    if (to - from > SUPPORT_GRANT_MAX_MS) throw bad('lasts longer than 24 hours');
  }
  return grants as SupportGrant[];
}

/** The grants in force at `now`: issued and not yet expired. */
export function liveGrants(grants: SupportGrant[] | undefined, now: number): SupportGrant[] {
  return (grants ?? []).filter((g) => Date.parse(g.issuedAt) <= now && now < Date.parse(g.expiresAt));
}

/**
 * What a v2 cell's holders and node agent take from the chain rather than from Diolog's settings (decision
 * 2026-11-30-cells-v2-settings): the region and the model regions the guard watches, and the digest of the trust message
 * the admins approved. Each is inherited from the statement before when a statement leaves it out.
 */
export interface ChainSettings {
  region?: string; modelRegions?: string[]; trustDigest?: string;
  supportGrants?: SupportGrant[];
  /** Every company-provider identity (`<issuer> <subject>`) any grant in the chain has named, so a former grantee stays staff. */
  supportIdentities?: string[];
}
const REGION = /^[a-z]{2}(-[a-z]+)+-\d$/;

/** When each device in a roster may sign: founders at once, a device a statement added from 24 hours after it. */
type Activity = Map<string, { key: KeyObject; from: number }>;

function activity(roster: Admin[], previous: Activity | null, addedAt: number): Activity {
  const out: Activity = new Map();
  for (const a of roster) for (const d of a.devices) {
    const name = `${a.id}/${d.id}`;
    const key = crypto.createPublicKey({ key: Buffer.from(d.publicKey, 'base64'), format: 'der', type: 'spki' });
    const before = previous?.get(name);
    // The same key under the same name keeps its standing; a new name, or a new key under an old name, waits.
    const same = before && before.key.export({ type: 'spki', format: 'der' }).equals(key.export({ type: 'spki', format: 'der' }));
    out.set(name, { key, from: previous === null ? 0 : same ? before.from : addedAt + DEVICE_WAIT_MS });
  }
  return out;
}

/**
 * The chain, verified from the binding's founding roster to its last statement, which is returned with its digest.
 * `canonicalBinding` is the bytes PCR15 measured; `now` the holder's clock. Throws on any link that does not hold.
 */
export function verifyTrustChain(fileJson: string, binding: BindingV2, canonicalBinding: Buffer, cellId: string, now: number,
  /** When this holder first saw a statement, by digest; the wait runs from the later of that and its signedAt. */
  firstSeen: (digest: string) => number | undefined = () => undefined): TrustStatement & { digest: string; chain: string[]; settings: ChainSettings;
    /** The roster in force after the last statement, each device with the time from which it may sign or recover. */
    devices: Record<string, { publicKey: string; agreementKey?: string; from: number }>;
    /** The kits in force, each with the time from which it may start a recovery. */
    kits: Record<string, { signingKey: string; agreementKey: string; from: number }> } {
  if (binding.v !== '2' || binding.cell !== cellId) throw new Error(`the binding is not a v2 binding for ${cellId}`);
  let roster = checkRoster(binding.admins, 'the founding roster');
  // A kit the binding carries counts at once, as a founder does; one a statement adds waits as an added phone does.
  let kits = new Map(checkKits(binding.kits ?? [], 'the binding').map((k) => [k.id, { ...k, from: 0 }]));
  let file: { v?: unknown; chain?: unknown };
  try {
    file = JSON.parse(fileJson) as typeof file;
  } catch {
    throw new Error('the trust chain is not JSON');
  }
  if (file.v !== '2' || !Array.isArray(file.chain) || !file.chain.length) throw new Error('the trust chain is not a v2 chain with at least one statement');
  let active = activity(roster, null, 0);
  let previous = bindingDigest(canonicalBinding);
  let last: (Body & { digest: string }) | undefined;
  let lastSignedAt = 0;
  const digests: string[] = [];
  const carried: ChainSettings = {};
  const named = new Set<string>();
  (file.chain as Link[]).forEach((link, i) => {
    if (!link || typeof link.statement !== 'string' || !Array.isArray(link.signatures) || !link.signatures.length) throw new Error(`statement ${i + 1} has no body or no signature`);
    const bytes = Buffer.from(link.statement, 'base64');
    let s: Body;
    try {
      s = JSON.parse(bytes.toString('utf8')) as Body;
    } catch {
      throw new Error(`statement ${i + 1}'s body is not JSON`);
    }
    if (s.v !== '2' || s.cell !== cellId) throw new Error(`statement ${i + 1} is not a v2 statement for ${cellId}`);
    if (s.sequence !== i + 1) throw new Error(`statement ${i + 1} says it is sequence ${String(s.sequence)}`);
    if (s.previous !== previous) throw new Error(`statement ${i + 1} does not name the one before it`);
    const signedAt = Date.parse(s.signedAt);
    if (typeof s.signedAt !== 'string' || Number.isNaN(signedAt)) throw new Error(`statement ${i + 1}'s signedAt is not a time`);
    if (signedAt > now + FUTURE_SKEW_MS) throw new Error(`statement ${i + 1} is dated ahead of this holder's clock`);
    if (signedAt < lastSignedAt) throw new Error(`statement ${i + 1} is dated before the one it follows`);
    // At least one device active before this statement signed it, by the time it says it was signed.
    const good = link.signatures.some((sig) => {
      const dev = typeof sig?.device === 'string' ? active.get(sig.device) : undefined;
      if (!dev || signedAt < dev.from || typeof sig.signature !== 'string') return false;
      return crypto.verify('sha256', bytes, dev.key, Buffer.from(sig.signature, 'base64'));
    });
    if (!good) throw new Error(`statement ${i + 1} is not signed by an active device of the roster before it`);
    if (typeof s.masterKeyCheck !== 'string' || !/^[0-9a-f]{64}$/.test(s.masterKeyCheck)) throw new Error(`statement ${i + 1}'s masterKeyCheck is not a SHA-256`);
    if (!Array.isArray(s.releases) || !s.releases.length || !s.releases.every((r: AcceptedRelease) => r && typeof r.id === 'string' && /^[a-z0-9][a-z0-9.-]{0,63}$/.test(r.id)
      && PCR.test(r.pcr4) && PCR.test(r.pcr12) && Number.isSafeInteger(r.sequence) && (r.revoked === undefined || typeof r.revoked === 'boolean'))) {
      throw new Error(`statement ${i + 1}'s releases are not a list of accepted releases`);
    }
    if (new Set(s.releases.map((r) => r.id)).size !== s.releases.length) throw new Error(`statement ${i + 1} names a release twice`);
    if (s.region !== undefined) {
      if (typeof s.region !== 'string' || !REGION.test(s.region)) throw new Error(`statement ${i + 1}'s region is not an AWS region`);
      carried.region = s.region;
    }
    if (s.modelRegions !== undefined) {
      if (!Array.isArray(s.modelRegions) || !s.modelRegions.length || s.modelRegions.length > 8 || !s.modelRegions.every((r) => typeof r === 'string' && REGION.test(r))) {
        throw new Error(`statement ${i + 1}'s modelRegions are not AWS regions`);
      }
      carried.modelRegions = [...s.modelRegions];
    }
    if (s.trustDigest !== undefined) {
      if (typeof s.trustDigest !== 'string' || !/^[0-9a-f]{64}$/.test(s.trustDigest)) throw new Error(`statement ${i + 1}'s trustDigest is not a SHA-256`);
      carried.trustDigest = s.trustDigest;
    }
    if (s.supportGrants !== undefined) {
      carried.supportGrants = checkGrants(s.supportGrants, `statement ${i + 1}`, signedAt);
      for (const g of carried.supportGrants) for (const p of g.staff) named.add(`${p.issuer} ${p.subject}`);
    }
    const digest = crypto.createHash('sha256').update(bytes).digest('hex');
    if (s.kits !== undefined) {
      const at = Math.max(signedAt, firstSeen(crypto.createHash('sha256').update(bytes).digest('hex')) ?? signedAt);
      kits = new Map(checkKits(s.kits, `statement ${i + 1}`).map((k) => {
        const before = kits.get(k.id);
        const same = before && before.signingKey === k.signingKey && before.agreementKey === k.agreementKey;
        return [k.id, { ...k, from: same ? before.from : at + DEVICE_WAIT_MS }];
      }));
    }
    if (s.admins !== undefined) {
      roster = checkRoster(s.admins, `statement ${i + 1}'s roster`);
      // A statement's signedAt is its signer's word, so a backdated addition would start the wait early; a running holder
      // measures it from when it first saw the statement.
      active = activity(roster, active, Math.max(signedAt, firstSeen(digest) ?? signedAt));
    }
    previous = digest;
    digests.push(digest);
    lastSignedAt = signedAt;
    last = { ...s, digest: previous };
  });
  const { v: _v, previous: _p, admins: _a, kits: _k, region: _r, modelRegions: _m, trustDigest: _t, supportGrants: _g, ...statement } = last!;
  const agreement = new Map<string, string | undefined>(roster.flatMap((a) => a.devices.map((d): [string, string | undefined] => [`${a.id}/${d.id}`, d.agreementKey])));
  const devices = Object.fromEntries([...active].map(([name, d]) => [name, { publicKey: d.key.export({ type: 'spki', format: 'der' }).toString('base64'),
    ...(agreement.get(name) ? { agreementKey: agreement.get(name)! } : {}), from: d.from }]));
  return { ...statement, chain: digests, settings: { ...carried, ...(named.size ? { supportIdentities: [...named].sort() } : {}) }, devices,
    kits: Object.fromEntries([...kits].map(([id, k]) => [id, { signingKey: k.signingKey, agreementKey: k.agreementKey, from: k.from }])) };
}

/** The roster in force after the chain's last statement, for the admin app and the hand-off's floor. */
export function currentRoster(fileJson: string, binding: BindingV2): Admin[] {
  let roster = binding.admins;
  for (const link of (JSON.parse(fileJson) as { chain: Link[] }).chain) {
    const s = JSON.parse(Buffer.from(link.statement, 'base64').toString('utf8')) as Body;
    if (s.admins !== undefined) roster = s.admins;
  }
  return roster;
}
