/**
 * Enrolment (docs/plans/cells-master-key.md 1.1; decision docs/decisions/2026-11-30-cells-enrolment.html): the first,
 * and only, time a key-holding company's master key is made. The first admin's app attests the node, then asks it to
 * begin with a request a founding device signs. The node's holder makes the key in memory and seals one copy to each
 * founding device's agreement key and one to each kit the binding carries. It returns the copies and the key's check
 * under a NitroTPM document whose user data is their digest, so the app can tell this answer from one made up by
 * whoever relays it. The key stays pending until the company's first chain statement, signed by a founder, carries that
 * check. Then it becomes the company's, the enrolment is written through to the key-use log, and a one-time marker is
 * created that no one can delete, so no node of this cell ever makes a second key.
 *
 * Copies use HPKE with DHKEM(P-256, HKDF-SHA256), HKDF-SHA256 and AES-256-GCM, because the Secure Enclave agrees keys on
 * P-256 only, with the info string `diolog-master-key-copy/v1|<cell>|<recipient>`, recipient being `<admin>/<device>`
 * or `kit/<id>`. A copy opens to the key and nothing else.
 */
import crypto from 'node:crypto';
import { Aes256Gcm, CipherSuite, DhkemP256HkdfSha256, HkdfSha256 } from '@hpke/core';
import { HandoffRefused, masterKeyCheck } from './handoff.ts';

const suite = new CipherSuite({ kem: new DhkemP256HkdfSha256(), kdf: new HkdfSha256(), aead: new Aes256Gcm() });
/** A pending key is forgotten if no statement commits it within this time, so an abandoned enrolment can start again. */
export const PENDING_MS = 15 * 60_000;

export interface Copy { recipient: string; enc: string; ciphertext: string }

const info = (cellId: string, recipient: string) => new TextEncoder().encode(`diolog-master-key-copy/v1|${cellId}|${recipient}`);

/** What a founding device signs to begin enrolment. */
export function enrolmentRequest(cellId: string, nonce: Buffer): Buffer {
  return Buffer.from(`diolog-enrolment-request/v1|${cellId}|${nonce.toString('hex')}`, 'utf8');
}

/** The user data the node attests to: the check and every copy, in one byte form. */
export function enrolmentDigest(cellId: string, check: string, copies: Copy[]): Buffer {
  const sorted = [...copies].sort((a, b) => (a.recipient < b.recipient ? -1 : 1)).map((c) => `${c.recipient}:${c.enc}:${c.ciphertext}`).join(',');
  return crypto.createHash('sha256').update(`diolog-enrolment/v1|${cellId}|${check}|${sorted}`).digest();
}

function point(spkiB64: string): Uint8Array {
  const key = crypto.createPublicKey({ key: Buffer.from(spkiB64, 'base64'), format: 'der', type: 'spki' });
  if (key.asymmetricKeyType !== 'ec' || key.asymmetricKeyDetails?.namedCurve !== 'prime256v1') throw new HandoffRefused('an agreement key is not a P-256 key');
  const jwk = key.export({ format: 'jwk' });
  return new Uint8Array(Buffer.concat([Buffer.from([4]), Buffer.from(jwk.x!, 'base64url'), Buffer.from(jwk.y!, 'base64url')]));
}

/** The key sealed to one recipient's agreement key. */
export async function sealCopy(cellId: string, recipient: string, agreementKey: string, key: Buffer): Promise<Copy> {
  const sender = await suite.createSenderContext({ recipientPublicKey: await suite.kem.deserializePublicKey(point(agreementKey)), info: info(cellId, recipient) });
  const ciphertext = Buffer.from(await sender.seal(new Uint8Array(key)));
  return { recipient, enc: Buffer.from(sender.enc).toString('base64'), ciphertext: ciphertext.toString('base64') };
}

/** The phone's or the kit's side, for the admin app and the tests: a copy opened with the agreement key's private half. */
export async function openCopy(cellId: string, copy: Copy, privateKey: crypto.KeyObject): Promise<Buffer> {
  const jwk = privateKey.export({ format: 'jwk' });
  const raw = await suite.kem.importKey('jwk', { kty: 'EC', crv: 'P-256', d: jwk.d!, x: jwk.x!, y: jwk.y! }, false);
  const pub = await suite.kem.importKey('jwk', { kty: 'EC', crv: 'P-256', x: jwk.x!, y: jwk.y! }, true);
  const recipient = await suite.createRecipientContext({ recipientKey: { privateKey: raw, publicKey: pub }, enc: Buffer.from(copy.enc, 'base64'), info: info(cellId, copy.recipient) });
  return Buffer.from(await recipient.open(Buffer.from(copy.ciphertext, 'base64')));
}

export interface Founders {
  /** Every founding device, by `<admin>/<device>`, with its signing key and the agreement key its copy is sealed to. */
  devices: Record<string, { publicKey: string; agreementKey?: string }>;
  admins: number;
  /** The kits the binding carries, by id. */
  kits: Record<string, { agreementKey: string }>;
}

export function createEnrolment(config: { cellId: string }, deps: {
  now(): number;
  /** Whether this node already holds a key, or the company already has a chain: then it is recovery, not enrolment. */
  holding(): boolean;
  chainExists(): boolean;
  founders(): Founders;
  /** `nitro-tpm-attest --nonce <nonce> --user-data <digest>`. */
  attest(nonce: Buffer, userData: Buffer): Promise<Buffer>;
  /** The one-time marker: whether this cell was ever enrolled, and creating it (never overwriting). */
  marker: { exists(): Promise<boolean>; create(body: string): Promise<'created' | 'exists'> };
  log(e: Record<string, unknown>): Promise<void>;
}) {
  let pending: { key: Buffer; check: string; at: number } | null = null;
  // One start and one commit at a time, each taken before its first await, so concurrent requests cannot both pass.
  let starting = false, committing = false;
  // Nonces are stateless (a time, random bytes and an HMAC under a key made here), so no caller can fill a pool; only
  // those spent by a request whose signature verified are remembered, for the minute they could otherwise be reused.
  const nonceKey = crypto.randomBytes(32);
  const spent = new Map<string, number>();
  const mac = (head: Buffer) => crypto.createHmac('sha256', nonceKey).update(head).digest().subarray(0, 16);
  async function begin(nonce: Buffer): Promise<{ check: string; copies: Copy[]; document: Buffer }> {
    if (await deps.marker.exists()) throw new HandoffRefused('this cell was enrolled before: an admin recovers its key, never enrols again');
    const f = deps.founders();
    // A cell goes live with two admins, or one admin and a kit (plan 1.9); every founding device needs its copy.
    if (f.admins < 2 && !Object.keys(f.kits).length) throw new HandoffRefused('a company enrols with two admins, or one admin and a printed kit');
    const missing = Object.entries(f.devices).filter(([, d]) => !d.agreementKey).map(([n]) => n);
    if (missing.length) throw new HandoffRefused(`these founding devices have no agreement key for their copy: ${missing.join(', ')}`);
    const master = crypto.randomBytes(32);
    const copies = [
      ...await Promise.all(Object.entries(f.devices).map(([name, d]) => sealCopy(config.cellId, name, d.agreementKey!, master))),
      ...await Promise.all(Object.entries(f.kits).map(([id, k]) => sealCopy(config.cellId, `kit/${id}`, k.agreementKey, master))),
    ];
    const check = masterKeyCheck(master);
    const document = await deps.attest(nonce, enrolmentDigest(config.cellId, check, copies));
    pending = { key: master, check, at: deps.now() };
    return { check, copies, document };
  }

  return {
    /** A nonce for the founding device to sign: one minute, one use. */
    nonce(): Buffer {
      const head = Buffer.alloc(16);
      head.writeBigUInt64BE(BigInt(deps.now()));
      crypto.randomBytes(8).copy(head, 8);
      return Buffer.concat([head, mac(head)]);
    },
    /** Begins enrolment for a founding device's signed request: a pending key, its sealed copies and check, attested. */
    async start(nonce: Buffer, device: string, signature: Buffer): Promise<{ check: string; copies: Copy[]; document: Buffer }> {
      if (deps.holding() || deps.chainExists()) throw new HandoffRefused('this cell already has a key: an admin recovers it, never enrols again');
      if (nonce.length !== 32) throw new HandoffRefused('the nonce is 32 bytes');
      const head = nonce.subarray(0, 16);
      const at = Number(head.readBigUInt64BE());
      if (!crypto.timingSafeEqual(nonce.subarray(16), mac(head)) || deps.now() - at > 60_000 || at > deps.now()) {
        throw new HandoffRefused('the nonce is not one this node issued in the last minute');
      }
      for (const [n, t] of spent) if (deps.now() - t > 60_000) spent.delete(n);
      if (spent.has(nonce.toString('hex'))) throw new HandoffRefused('the nonce is not one this node issued in the last minute');
      const f = deps.founders();
      const signer = f.devices[device];
      const key = signer ? crypto.createPublicKey({ key: Buffer.from(signer.publicKey, 'base64'), format: 'der', type: 'spki' }) : undefined;
      if (!key || !crypto.verify('sha256', enrolmentRequest(config.cellId, nonce), key, signature)) throw new HandoffRefused('the request is not signed by a founding device');
      if (starting || committing || (pending && deps.now() - pending.at < PENDING_MS)) throw new HandoffRefused('an enrolment is already pending: finish it, or start again in 15 minutes');
      spent.set(nonce.toString('hex'), deps.now());
      starting = true;
      try {
        return await begin(nonce);
      } finally {
        starting = false;
      }
    },

    /**
     * Commits the pending key once the company's chain, already verified by the holder's reader, carries its check: the
     * marker is created first (so a second enrolment fails even on another node), the enrolment is written through to
     * the key-use log, and the key is returned for the holder to keep.
     */
    async commit(statement: { sequence: number; masterKeyCheck: string; digest: string }): Promise<Buffer> {
      const p = pending;
      if (committing || starting) throw new HandoffRefused('an enrolment step is already in progress');
      if (!p || deps.now() - p.at >= PENDING_MS) throw new HandoffRefused('no enrolment is pending');
      if (!crypto.timingSafeEqual(Buffer.from(statement.masterKeyCheck, 'hex'), Buffer.from(p.check, 'hex'))) {
        throw new HandoffRefused("the company's statement does not carry the pending key's check");
      }
      committing = true;
      try {
        // The record first, then the marker: a log that cannot be written leaves the enrolment to be tried again, never a
        // marker with no key behind it, which would close enrolment for good.
        await deps.log({ event: 'enrolled', cell: config.cellId, sequence: statement.sequence, check: p.check, at: new Date(deps.now()).toISOString() });
        const body = JSON.stringify({ v: '1', cell: config.cellId, masterKeyCheck: p.check, statement: statement.digest, at: new Date(deps.now()).toISOString() });
        if (await deps.marker.create(body) === 'exists') {
          if (pending === p) pending = null;
          throw new HandoffRefused('this cell was enrolled before: an admin recovers its key, never enrols again');
        }
        if (pending === p) pending = null;
        return p.key;
      } finally {
        committing = false;
      }
    },
  };
}
