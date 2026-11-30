/**
 * The sealed channel between a cell and the attested query node (decision
 * docs/decisions/2026-11-30-cells-query-channel.html; plan 3.7). Framed as Oblivious HTTP (RFC 9458) over HPKE with
 * DHKEM(P-384, HKDF-SHA384), HKDF-SHA384 and AES-256-GCM, the suites the hand-off already uses:
 *
 *   key config        key_id(1) kem_id(2) public_key(97) suites_len(2) kdf_id(2) aead_id(2)          (RFC 9458 3.1)
 *   request           hdr = key_id kem_id kdf_id aead_id; enc, ct = Seal(pk, "message/bhttp request"||0||hdr, msg)
 *                     sent as hdr || enc || ct                                                         (RFC 9458 4.3)
 *   response          secret = Export("message/bhttp response", 32); nonce = random(32);
 *                     prk = Extract(enc || nonce, secret); key = Expand(prk, "key", 32); iv = Expand(prk, "nonce", 12)
 *                     sent as nonce || AES-256-GCM(key, iv, msg)                                       (RFC 9458 4.4)
 *
 * The messages inside are a look-up as JSON ({method, path, body}) and its answer ({status, body}), not Binary HTTP: a
 * cell sends only three kinds of look-up, so a fixed shape is easier to check on both ends than general HTTP.
 *
 * The query node proves its key with a NitroTPM document whose public key is the HPKE key and whose user data is the
 * SHA-256 of the key config. A cell checks it against the Nitro root, its age, the query binding's PCR15 and a release
 * it can verify, and caches it until it is five minutes old, so no cell spends one of the TPM's few documents.
 */
import crypto from 'node:crypto';
import { Aes256Gcm, CipherSuite, DhkemP384HkdfSha384, HkdfSha384 } from '@hpke/core';
import { verifyNitroAttestation } from './nitro.ts';

const suite = new CipherSuite({ kem: new DhkemP384HkdfSha384(), kdf: new HkdfSha384(), aead: new Aes256Gcm() });
const KEM = 0x0011, KDF = 0x0002, AEAD = 0x0002;
const NPK = 97, NENC = 97;
/** How old a query node's document may be before a cell fetches a fresh one. */
export const CONFIG_MAX_AGE_MS = 5 * 60_000;
const ZERO = '0'.repeat(96);

export class ChannelRefused extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ChannelRefused';
  }
}

function hdr(keyId: number): Buffer {
  const b = Buffer.alloc(7);
  b.writeUInt8(keyId, 0); b.writeUInt16BE(KEM, 1); b.writeUInt16BE(KDF, 3); b.writeUInt16BE(AEAD, 5);
  return b;
}

/** RFC 9458's key config for one key. */
export function keyConfig(keyId: number, publicKey: Uint8Array): Buffer {
  if (publicKey.length !== NPK) throw new Error('a P-384 public key is 97 bytes');
  const b = Buffer.alloc(1 + 2 + NPK + 2 + 4);
  b.writeUInt8(keyId, 0); b.writeUInt16BE(KEM, 1); Buffer.from(publicKey).copy(b, 3);
  b.writeUInt16BE(4, 3 + NPK); b.writeUInt16BE(KDF, 5 + NPK); b.writeUInt16BE(AEAD, 7 + NPK);
  return b;
}

function parseKeyConfig(config: Buffer): { keyId: number; publicKey: Buffer } {
  if (config.length !== 1 + 2 + NPK + 2 + 4 || config.readUInt16BE(1) !== KEM || config.readUInt16BE(3 + NPK) !== 4
    || config.readUInt16BE(5 + NPK) !== KDF || config.readUInt16BE(7 + NPK) !== AEAD) throw new ChannelRefused('the key config is not one P-384 key with HKDF-SHA384 and AES-256-GCM');
  return { keyId: config.readUInt8(0), publicKey: config.subarray(3, 3 + NPK) };
}

const hmac = (key: Buffer, data: Buffer) => crypto.createHmac('sha384', key).update(data).digest();
function expand(prk: Buffer, info: string, length: number): Buffer {
  const out: Buffer[] = [];
  let t = Buffer.alloc(0);
  for (let i = 1; Buffer.concat(out).length < length; i++) { t = hmac(prk, Buffer.concat([t, Buffer.from(info), Buffer.from([i])])); out.push(t); }
  return Buffer.concat(out).subarray(0, length);
}
function responseKeys(secret: Buffer, enc: Buffer, nonce: Buffer): { key: Buffer; iv: Buffer } {
  const prk = hmac(Buffer.concat([enc, nonce]), secret);
  return { key: expand(prk, 'key', 32), iv: expand(prk, 'nonce', 12) };
}
const requestInfo = (h: Buffer) => Buffer.concat([Buffer.from('message/bhttp request'), Buffer.from([0]), h]);

export interface Lookup { method: 'GET' | 'POST'; path: string; body?: unknown }
export interface Answer { status: number; body: unknown }

/** The cell's side: one sealed look-up, and the function that opens its answer. */
export async function sealLookup(config: Buffer, lookup: Lookup): Promise<{ sealed: Buffer; open: (response: Buffer) => Answer }> {
  const { keyId, publicKey } = parseKeyConfig(config);
  const h = hdr(keyId);
  const sender = await suite.createSenderContext({ recipientPublicKey: await suite.kem.deserializePublicKey(new Uint8Array(publicKey)), info: requestInfo(h) });
  const ct = Buffer.from(await sender.seal(Buffer.from(JSON.stringify(lookup))));
  const enc = Buffer.from(sender.enc);
  const secret = Buffer.from(await sender.export(Buffer.from('message/bhttp response'), 32));
  return {
    sealed: Buffer.concat([h, enc, ct]),
    open(response: Buffer): Answer {
      if (response.length < 32 + 16) throw new ChannelRefused('the sealed answer is too short');
      const nonce = response.subarray(0, 32);
      const { key, iv } = responseKeys(secret, enc, nonce);
      const d = crypto.createDecipheriv('aes-256-gcm', key, iv);
      d.setAuthTag(response.subarray(response.length - 16));
      let plain: Buffer;
      try {
        plain = Buffer.concat([d.update(response.subarray(32, response.length - 16)), d.final()]);
      } catch {
        throw new ChannelRefused('the answer does not open under this look-up');
      }
      const a = JSON.parse(plain.toString('utf8')) as Answer;
      if (!Number.isInteger(a.status)) throw new ChannelRefused('the answer has no status');
      return a;
    },
  };
}

/** The query node's side: a look-up opened with its in-memory key, and the function that seals the answer. */
export async function openLookup(keyPair: CryptoKeyPair, keyId: number, sealed: Buffer): Promise<{ lookup: Lookup; seal: (answer: Answer) => Buffer }> {
  if (sealed.length < 7 + NENC + 16) throw new ChannelRefused('the sealed look-up is too short');
  const h = sealed.subarray(0, 7);
  if (!h.equals(hdr(keyId))) throw new ChannelRefused('the look-up is for another key or suite');
  const enc = sealed.subarray(7, 7 + NENC);
  let recipient: Awaited<ReturnType<typeof suite.createRecipientContext>>;
  let plain: Buffer;
  try {
    recipient = await suite.createRecipientContext({ recipientKey: keyPair, enc, info: requestInfo(h) });
    plain = Buffer.from(await recipient.open(sealed.subarray(7 + NENC)));
  } catch {
    throw new ChannelRefused('the look-up does not open under this key');
  }
  const lookup = JSON.parse(plain.toString('utf8')) as Lookup;
  if ((lookup.method !== 'GET' && lookup.method !== 'POST') || typeof lookup.path !== 'string') throw new ChannelRefused('the look-up has no method and path');
  const secret = Buffer.from(await recipient.export(Buffer.from('message/bhttp response'), 32));
  return {
    lookup,
    seal(answer: Answer): Buffer {
      const nonce = crypto.randomBytes(32);
      const { key, iv } = responseKeys(secret, Buffer.from(enc), nonce);
      const c = crypto.createCipheriv('aes-256-gcm', key, iv);
      const ct = Buffer.concat([c.update(Buffer.from(JSON.stringify(answer))), c.final()]);
      return Buffer.concat([nonce, ct, c.getAuthTag()]);
    },
  };
}

/** The query node's key pair and its config, made in memory at start. */
export async function makeQueryKey(): Promise<{ keyPair: CryptoKeyPair; keyId: number; config: Buffer; spki: Buffer }> {
  const keyPair = await suite.kem.generateKeyPair();
  const point = Buffer.from(await suite.kem.serializePublicKey(keyPair.publicKey));
  const keyId = crypto.randomInt(0, 256);
  const spki = crypto.createPublicKey({ key: { kty: 'EC', crv: 'P-384', x: point.subarray(1, 49).toString('base64url'), y: point.subarray(49).toString('base64url') }, format: 'jwk' })
    .export({ type: 'spki', format: 'der' });
  return { keyPair, keyId, config: keyConfig(keyId, point), spki };
}

/** The user data a query node attests to for its key config. */
export const configUserData = (config: Buffer) => crypto.createHash('sha256').update(Buffer.from('diolog-query-key/v1|')).update(config).digest();

/**
 * The cell's check of a query node's key config and document: the Nitro root, the document's age, its public key and
 * user data naming this config, no empty measurement, PCR15 the query binding the image pins, and a release the caller
 * accepts. Returns the config to seal to.
 */
export function verifyQueryConfig(config: Buffer, document: Buffer, deps: {
  now: number; queryPcr15: string; acceptRelease(pcr4: string, pcr12: string): boolean; rootFingerprint256?: string;
}): Buffer {
  const doc = verifyNitroAttestation(document, { now: deps.now, ...(deps.rootFingerprint256 ? { rootFingerprint256: deps.rootFingerprint256 } : {}) });
  if (deps.now - doc.timestamp > CONFIG_MAX_AGE_MS) throw new ChannelRefused("the query node's document is over five minutes old");
  const { publicKey } = parseKeyConfig(config);
  if (!doc.publicKey) throw new ChannelRefused("the query node's document carries no public key");
  const jwk = crypto.createPublicKey({ key: doc.publicKey, format: 'der', type: 'spki' }).export({ format: 'jwk' });
  const attested = Buffer.concat([Buffer.from([4]), Buffer.from(jwk.x!, 'base64url'), Buffer.from(jwk.y!, 'base64url')]);
  if (!attested.equals(publicKey)) throw new ChannelRefused("the key config is not the key the query node's document carries");
  if (!doc.userData || !doc.userData.equals(configUserData(config))) throw new ChannelRefused("the query node's document does not name this key config");
  const [pcr4, pcr12, pcr15] = [doc.pcrs[4], doc.pcrs[12], doc.pcrs[15]];
  // PCR12 may be zero (a UKI's own command line is not measured there) and is matched exactly by acceptRelease.
  if (!pcr4 || pcr12 === undefined || !pcr15 || [pcr4, pcr15].includes(ZERO)) throw new ChannelRefused('the query node reports empty measurements');
  if (pcr15 !== deps.queryPcr15) throw new ChannelRefused('the node is not the query node (PCR15)');
  if (!deps.acceptRelease(pcr4, pcr12)) throw new ChannelRefused('the query node runs no release this cell can verify');
  return config;
}
