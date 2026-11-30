/**
 * The master key's hand-off between sealed holders (docs/plans/cells-master-key.md 1.3; decision
 * docs/decisions/2026-11-29-cells-master-key-no-account.html). A company that holds its own key has no KMS key: its
 * master key lives only in the memory of its cell's node and of its keeper, and passes to a new node only through this.
 *
 * The newcomer makes a P-384 key pair in memory, takes a single-use nonce from a live holder, and asks its NitroTPM for
 * an attestation document carrying that public key and nonce. The holder checks the document as AWS's guide describes
 * (nitro.ts), that it is fresh and answers this holder's nonce, that PCR15 is the company's binding, and that PCR4 and
 * PCR12 are a release the company accepted, at or above the holder's own (or, when the holder's own release has been
 * revoked, the newest accepted one before it, so a rollback still works). Only then does it seal the master key to the
 * attested public key with HPKE (RFC 9180: DHKEM(P-384, HKDF-SHA384), HKDF-SHA384, AES-256-GCM), with the cell, the
 * nonce and the release in the info, so the answer opens only for that document's key and for that release. Every
 * hand-off is one line in the key-use log (plan 1.5).
 *
 * The newcomer checks what it opened against the company's key check (`masterKeyCheck`), which reaches it in the
 * company's countersigned settings. Without that, whoever controls the network between the two could answer in the
 * holder's place with a key of its own sealed to the newcomer's attested key, and new data would be written under a
 * key that party knows.
 */
import crypto from 'node:crypto';
import { Aes256Gcm, CipherSuite, DhkemP384HkdfSha384, HkdfSha384 } from '@hpke/core';
import { verifyNitroAttestation, NITRO_ROOT_SHA256 } from './nitro.ts';

const suite = new CipherSuite({ kem: new DhkemP384HkdfSha384(), kdf: new HkdfSha384(), aead: new Aes256Gcm() });
const NONCE_TTL_MS = 60_000;
const FRESH_MS = 5 * 60_000;
const PCR = /^[0-9a-f]{96}$/;
const ZERO = '0'.repeat(96);

export interface AcceptedRelease {
  id: string;
  pcr4: string;
  pcr12: string;
  /** Its place in the release log: a later release has a larger sequence. */
  sequence: number;
  revoked?: boolean;
  /** The commit, images and public log entry the holder checks the release against (release-log.ts checkReleaseEntries). */
  source?: string;
  images?: Record<string, string>;
  log?: unknown;
}

export interface HolderConfig {
  cellId: string;
  /** PCR15 of every node bound to this company: the hash of its binding. */
  pcr15: string;
  /** The release this holder runs. */
  ownRelease: string;
  rootFingerprint256?: string;
}

export interface HolderDeps {
  now(): number;
  /** The releases the company accepted, as the public release log carries them (plan section 2). */
  releases(): AcceptedRelease[];
  /** The master key this holder holds, or null. */
  masterKey(): Buffer | null;
  /**
   * The newest company-signed trust set this holder has accepted (docs/decisions/2026-11-30-cells-trust-freshness.html):
   * its sequence and the SHA-256 of its statement. It travels sealed beside the key, so a newcomer never starts from a
   * floor lower than the holder's.
   */
  floor(): TrustFloor;
  /** One line in the key-use log (plan 1.5). */
  /** Resolves once the line is recorded; the sealed key goes out only after. */
  log(entry: Record<string, unknown>): void | Promise<void>;
}

/** A one-way check of the master key, which the company signs into its settings: SHA-256 of a key derived from it. */
export function masterKeyCheck(master: Buffer): string {
  if (master.length !== 32) throw new Error('the master key is 32 bytes');
  return crypto.createHash('sha256').update(Buffer.from(crypto.hkdfSync('sha256', master, Buffer.alloc(0), 'diolog/master-key-check/v1', 32))).digest('hex');
}

export interface TrustFloor {
  sequence: number;
  /** SHA-256 of the trust statement's signed bytes, hex. */
  digest: string;
}

/** The sealed answer's plaintext: the 32-byte key, the floor's sequence (8 bytes, big-endian) and its digest (32). */
export function packHandoff(key: Buffer, floor: TrustFloor): Buffer {
  if (key.length !== 32) throw new Error('the master key is 32 bytes');
  if (!Number.isSafeInteger(floor.sequence) || floor.sequence < 1) throw new Error('the trust floor is a positive sequence');
  if (!/^[0-9a-f]{64}$/.test(floor.digest)) throw new Error("the trust floor's digest is a SHA-256");
  const seq = Buffer.alloc(8);
  seq.writeBigUInt64BE(BigInt(floor.sequence));
  return Buffer.concat([key, seq, Buffer.from(floor.digest, 'hex')]);
}

export function unpackHandoff(plain: Buffer): { key: Buffer; floor: TrustFloor } {
  if (plain.length !== 72) throw new Error(`the holder answered with ${plain.length} bytes, not a key and a trust floor`);
  const sequence = Number(plain.readBigUInt64BE(32));
  if (!Number.isSafeInteger(sequence) || sequence < 1) throw new Error("the holder's trust floor is not a positive sequence");
  return { key: Buffer.from(plain.subarray(0, 32)), floor: { sequence, digest: plain.subarray(40).toString('hex') } };
}

export class HandoffRefused extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'HandoffRefused';
  }
}

/** What a holder seals the master key under: the cell, the nonce it issued and the release it matched. */
function info(cellId: string, nonce: Buffer, release: string): Uint8Array {
  return new TextEncoder().encode(`diolog-master-key-handoff/v1|${cellId}|${nonce.toString('hex')}|${release}`);
}

/** A P-384 public key from SPKI DER to the uncompressed point HPKE takes; throws on any other key. */
function p384Point(spki: Buffer): Uint8Array {
  let key: crypto.KeyObject;
  try {
    key = crypto.createPublicKey({ key: spki, format: 'der', type: 'spki' });
  } catch {
    throw new HandoffRefused('the attested public key is not an SPKI key');
  }
  if (key.asymmetricKeyType !== 'ec' || key.asymmetricKeyDetails?.namedCurve !== 'secp384r1') throw new HandoffRefused('the attested public key is not a P-384 key');
  const jwk = key.export({ format: 'jwk' });
  return new Uint8Array(Buffer.concat([Buffer.from([4]), Buffer.from(jwk.x!, 'base64url'), Buffer.from(jwk.y!, 'base64url')]));
}

/** Whether a release may receive the key from a holder on `own`. */
export function mayReceive(target: AcceptedRelease, own: AcceptedRelease | undefined, releases: AcceptedRelease[]): boolean {
  if (target.revoked || !own) return false;
  if (target.sequence >= own.sequence) return true;
  if (!own.revoked) return false;
  const before = releases.filter((r) => !r.revoked && r.sequence < own.sequence).sort((a, b) => b.sequence - a.sequence)[0];
  return before?.id === target.id;
}

export function createHolder(config: HolderConfig, deps: HolderDeps) {
  if (!/^[a-z0-9]([a-z0-9-]{0,38}[a-z0-9])?$/.test(config.cellId)) throw new Error(`${config.cellId} is not a cell id`);
  if (!PCR.test(config.pcr15) || config.pcr15 === ZERO) throw new Error("the company's PCR15 is a SHA-384 register value");
  // Nonces are stateless: the issue time, eight random bytes and an HMAC over both under a key that lives only in this
  // process. Issuing one stores nothing, so callers cannot use up a pool; a nonce is marked used only when a verified
  // document answers it, which takes a genuine Nitro attestation.
  const secret = crypto.randomBytes(32);
  const used = new Map<string, number>();
  const mac = (head: Buffer) => crypto.createHmac('sha256', secret).update(head).digest().subarray(0, 16);
  function issuedAt(nonce: Buffer): number | undefined {
    if (nonce.length !== 32) return undefined;
    const head = nonce.subarray(0, 16);
    if (!crypto.timingSafeEqual(mac(head), nonce.subarray(16))) return undefined;
    return Number(head.readBigUInt64BE(0));
  }

  return {
    /** A single-use nonce for one newcomer's attestation document, good for a minute. */
    issueNonce(): Buffer {
      const head = Buffer.alloc(16);
      head.writeBigUInt64BE(BigInt(deps.now()), 0);
      crypto.randomBytes(8).copy(head, 8);
      return Buffer.concat([head, mac(head)]);
    },

    /** The master key sealed to the newcomer's attested key, or a refusal saying why. */
    async handOff(document: Buffer): Promise<{ release: string; enc: Buffer; ciphertext: Buffer }> {
      const t = deps.now();
      let doc;
      try {
        doc = verifyNitroAttestation(document, { rootFingerprint256: config.rootFingerprint256 ?? NITRO_ROOT_SHA256, now: t });
      } catch (e) {
        throw new HandoffRefused(`the attestation document does not verify: ${(e as Error).message}`);
      }
      // A verified document that answers a nonce uses it up, whatever is wrong with it after that.
      const nonce = doc.nonce;
      const at = nonce ? issuedAt(nonce) : undefined;
      if (!nonce || at === undefined || t - at > NONCE_TTL_MS || at > t + 1000 || used.has(nonce.toString('hex'))) {
        throw new HandoffRefused('the attestation document does not answer a nonce this holder issued');
      }
      for (const [n, u] of used) if (t - u > NONCE_TTL_MS) used.delete(n);
      used.set(nonce.toString('hex'), at);
      if (Math.abs(t - doc.timestamp) > FRESH_MS) throw new HandoffRefused('the attestation document is not fresh');
      if (!doc.publicKey) throw new HandoffRefused('the attestation document carries no public key');
      const recipient = p384Point(doc.publicKey);
      const [pcr4, pcr12, pcr15] = [doc.pcrs[4], doc.pcrs[12], doc.pcrs[15]];
      // PCR4 (the boot chain) and PCR15 (the binding) are never zero on a measured, bound boot. PCR12 is zero on every
      // release whose UKI carries its command line, since systemd-stub measures only overrides there; it must equal the
      // accepted release's value exactly, zero included, so an override makes it a release no one accepted.
      if (!pcr4 || pcr12 === undefined || !pcr15 || [pcr4, pcr15].includes(ZERO)) throw new HandoffRefused('the node reports empty measurements');
      if (pcr15 !== config.pcr15) throw new HandoffRefused("the node is not bound to this company (PCR15)");
      const releases = deps.releases();
      const target = releases.find((r) => r.pcr4 === pcr4 && r.pcr12 === pcr12);
      if (!target) throw new HandoffRefused('the node runs no release the company accepted');
      if (!mayReceive(target, releases.find((r) => r.id === config.ownRelease), releases)) {
        throw new HandoffRefused(`release ${target.id} may not receive the key from a holder on ${config.ownRelease}`);
      }
      const master = deps.masterKey();
      if (!master) throw new HandoffRefused('this holder holds no key');
      const sender = await suite.createSenderContext({ recipientPublicKey: await suite.kem.deserializePublicKey(recipient), info: info(config.cellId, nonce, target.id) });
      const ciphertext = Buffer.from(await sender.seal(packHandoff(master, deps.floor())));
      await deps.log({ event: 'handoff', cell: config.cellId, to: doc.moduleId, release: target.id, at: new Date(t).toISOString() });
      return { release: target.id, enc: Buffer.from(sender.enc), ciphertext };
    },
  };
}

/**
 * The newcomer's side: a key pair in memory, a nonce from a holder, an attestation over both, and the answer opened.
 * `ownRelease` is the release this node runs, so an answer sealed for any other release does not open, and
 * `expectedCheck` the company's key check, so a key that is not the company's is refused. It returns the key and the
 * holder's trust floor, which the newcomer starts its own floor from.
 */
export async function receiveMasterKey(cellId: string, ownRelease: string, expectedCheck: string, holder: {
  nonce(): Promise<Buffer>;
  attest(publicKeySpki: Buffer, nonce: Buffer): Promise<Buffer>;
  handOff(document: Buffer): Promise<{ release: string; enc: Buffer; ciphertext: Buffer }>;
}): Promise<{ key: Buffer; floor: TrustFloor }> {
  const pair = await suite.kem.generateKeyPair();
  const point = Buffer.from(await suite.kem.serializePublicKey(pair.publicKey));
  const spki = crypto.createPublicKey({ key: { kty: 'EC', crv: 'P-384', x: point.subarray(1, 49).toString('base64url'), y: point.subarray(49).toString('base64url') }, format: 'jwk' })
    .export({ type: 'spki', format: 'der' });
  const nonce = await holder.nonce();
  const answer = await holder.handOff(await holder.attest(spki, nonce));
  const recipient = await suite.createRecipientContext({ recipientKey: pair, enc: answer.enc, info: info(cellId, nonce, ownRelease) });
  const { key, floor } = unpackHandoff(Buffer.from(await recipient.open(answer.ciphertext)));
  if (!/^[0-9a-f]{64}$/.test(expectedCheck) || !crypto.timingSafeEqual(Buffer.from(masterKeyCheck(key), 'hex'), Buffer.from(expectedCheck, 'hex'))) {
    throw new HandoffRefused("the key handed over is not the company's: it does not match the key check in the company's settings");
  }
  return { key, floor };
}
