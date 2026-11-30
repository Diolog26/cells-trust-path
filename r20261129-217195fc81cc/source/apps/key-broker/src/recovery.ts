/**
 * Recovery (docs/plans/cells-master-key.md 1.8): with no holder live, an admin's phone, or the printed kit's app, sends
 * the company's master key to a new node. The direction is the hand-off's reversed, and so is who attests: the node
 * makes a fresh P-384 key, attests to it over the phone's nonce (NitroTPM, so the phone can check the node runs an
 * accepted release under the company's binding before it sends anything), and the phone seals the key and its trust
 * floor to that key with HPKE (DHKEM(P-384, HKDF-SHA384), HKDF-SHA384, AES-256-GCM), as a holder does.
 *
 * The info string is `diolog-master-key-recovery/v1|<cell>|<nonce>|<release>`, apart from the hand-off's, so neither
 * answer opens as the other. A node accepts a recovered key only while it holds none, and only when it matches the key
 * check in the company's verified trust statement, so nobody without the company's key can give it one; the floor that
 * comes with it is the phone's record of the newest trust set, since no holder is left to hand one over
 * (docs/decisions/2026-11-30-cells-trust-freshness.html).
 *
 * Only an admin's phone can start one (decision 2026-11-30-cells-recovery-path): the attestation request is signed,
 * ECDSA P-256 over `diolog-recovery-request/v1|<cell>|<nonce>`, by a device on the company's current roster, before the
 * node spends a TPM document or a pending slot on it.
 */
import crypto from 'node:crypto';
import { Aes256Gcm, CipherSuite, DhkemP384HkdfSha384, HkdfSha384 } from '@hpke/core';
import { HandoffRefused, masterKeyCheck, packHandoff, unpackHandoff, type TrustFloor } from './handoff.ts';

const suite = new CipherSuite({ kem: new DhkemP384HkdfSha384(), kdf: new HkdfSha384(), aead: new Aes256Gcm() });
const PENDING_MS = 5 * 60_000;
const MAX_PENDING = 8;

/** What a phone signs to start a recovery. */
export function requestMessage(cellId: string, nonce: Buffer): Buffer {
  return Buffer.from(`diolog-recovery-request/v1|${cellId}|${nonce.toString('hex')}`, 'utf8');
}

function info(cellId: string, nonce: Buffer, release: string): Uint8Array {
  return new TextEncoder().encode(`diolog-master-key-recovery/v1|${cellId}|${nonce.toString('hex')}|${release}`);
}

/** The node's side: an attested key for each phone's nonce, then the sealed key opened and checked. */
export function createRecoveryReceiver(config: { cellId: string; ownRelease: string }, deps: {
  now(): number;
  /** `nitro-tpm-attest --public-key <spki> --nonce <nonce>`: a fresh document over this key. */
  attest(publicKeySpki: Buffer, nonce: Buffer): Promise<Buffer>;
  /** The key check in the company's verified trust statement. */
  expectedCheck(): string;
  /** Whether this node already holds the key. */
  holding(): boolean;
  /** The public key of a device on the company's current roster, by `<admin>/<device>`, or undefined. */
  deviceKey(device: string): crypto.KeyObject | undefined;
  /** Resolves once the line is recorded; the key is taken only after. */
  log(e: Record<string, unknown>): void | Promise<void>;
}) {
  const pending = new Map<string, { pair: CryptoKeyPair; at: number }>();
  const sweep = () => { for (const [k, v] of pending) if (deps.now() - v.at > PENDING_MS) pending.delete(k); };
  let reserved = 0;
  async function attestFor(nonce: Buffer): Promise<{ document: Buffer; release: string }> {
    const pair = await suite.kem.generateKeyPair();
    const point = Buffer.from(await suite.kem.serializePublicKey(pair.publicKey));
    const spki = crypto.createPublicKey({ key: { kty: 'EC', crv: 'P-384', x: point.subarray(1, 49).toString('base64url'), y: point.subarray(49).toString('base64url') }, format: 'jwk' })
      .export({ type: 'spki', format: 'der' });
    const document = await deps.attest(spki, nonce);
    pending.set(nonce.toString('hex'), { pair, at: deps.now() });
    return { document, release: config.ownRelease };
  }
  return {
    /** A document over a fresh key for this nonce; the phone checks it before sealing anything to the key. */
    async attestation(nonce: Buffer, device: string, signature: Buffer): Promise<{ document: Buffer; release: string }> {
      if (deps.holding()) throw new HandoffRefused('this node already holds the key');
      if (nonce.length !== 32) throw new HandoffRefused('the nonce is 32 bytes');
      const key = deps.deviceKey(device);
      if (!key || !crypto.verify('sha256', requestMessage(config.cellId, nonce), key, signature)) throw new HandoffRefused("the request is not signed by a device on the company's roster");
      sweep();
      if (pending.has(nonce.toString('hex'))) throw new HandoffRefused('this nonce is already pending');
      if (pending.size + reserved >= MAX_PENDING) throw new HandoffRefused('too many recoveries are pending; try again in a few minutes');
      // The slot is taken before the work, so concurrent requests cannot all pass the count and then all attest.
      reserved++;
      try {
        return await attestFor(nonce);
      } finally {
        reserved--;
      }
    },
    /** The key and floor the phone sealed; refused unless it is the company's key and this node holds none. */
    async recover(nonce: Buffer, enc: Buffer, ciphertext: Buffer): Promise<{ key: Buffer; floor: TrustFloor }> {
      if (deps.holding()) throw new HandoffRefused('this node already holds the key');
      sweep();
      const slot = pending.get(nonce.toString('hex'));
      if (!slot) throw new HandoffRefused('no recovery is pending for this nonce');
      pending.delete(nonce.toString('hex'));
      let plain: Buffer;
      try {
        const recipient = await suite.createRecipientContext({ recipientKey: slot.pair, enc, info: info(config.cellId, nonce, config.ownRelease) });
        plain = Buffer.from(await recipient.open(ciphertext));
      } catch {
        throw new HandoffRefused('the recovery copy does not open for this node');
      }
      const { key, floor } = unpackHandoff(plain);
      const expected = deps.expectedCheck();
      if (!/^[0-9a-f]{64}$/.test(expected) || !crypto.timingSafeEqual(Buffer.from(masterKeyCheck(key), 'hex'), Buffer.from(expected, 'hex'))) {
        throw new HandoffRefused("the recovered key is not the company's: it does not match the key check in its trust statement");
      }
      await deps.log({ event: 'recovered', cell: config.cellId, release: config.ownRelease, floor: floor.sequence, at: new Date(deps.now()).toISOString() });
      return { key, floor };
    },
  };
}

/**
 * The phone's side, for the admin app and the tests: the key and floor sealed to the attested key in the node's document,
 * which the caller has already verified (nitro.ts) and found to be an accepted release under the company's binding.
 */
export async function sealRecovery(cellId: string, nonce: Buffer, release: string, attestedSpki: Buffer, key: Buffer, floor: TrustFloor): Promise<{ enc: Buffer; ciphertext: Buffer }> {
  const pub = crypto.createPublicKey({ key: attestedSpki, format: 'der', type: 'spki' });
  if (pub.asymmetricKeyType !== 'ec' || pub.asymmetricKeyDetails?.namedCurve !== 'secp384r1') throw new HandoffRefused('the attested key is not a P-384 key');
  const jwk = pub.export({ format: 'jwk' });
  const point = new Uint8Array(Buffer.concat([Buffer.from([4]), Buffer.from(jwk.x!, 'base64url'), Buffer.from(jwk.y!, 'base64url')]));
  const sender = await suite.createSenderContext({ recipientPublicKey: await suite.kem.deserializePublicKey(point), info: info(cellId, nonce, release) });
  const ciphertext = Buffer.from(await sender.seal(packHandoff(key, floor)));
  return { enc: Buffer.from(sender.enc), ciphertext };
}
