/**
 * A NitroTPM attestation document checked as AWS's validation guide describes, for the master-key hand-off between
 * sealed holders (docs/plans/cells-master-key.md 1.3): COSE_Sign1 with ES384, the CA bundle from the pinned root down to
 * the document's certificate, every certificate in date, and the signature over the payload. It returns the payload's
 * fields, the attested public key among them, because a holder encrypts the master key to that key alone.
 *
 * The same checks as `verifyNitroAttestation` in apps/infra/cells/cell/src/acceptor.cjs (the company's origin probe);
 * that one does not return the public key, which the probe has no use for. A change to either checks both.
 */
import crypto from 'node:crypto';

/** AWS_NitroEnclaves_Root-G1's SHA-256 fingerprint, as AWS publishes it for NitroTPM documents (CN=aws.nitro-enclaves). */
export const NITRO_ROOT_SHA256 = '64:1A:03:21:A3:E2:44:EF:E4:56:46:31:95:D6:06:31:7E:D7:CD:CC:3C:17:56:E0:98:93:F3:C6:8F:79:BB:5B';

type Cbor = number | string | boolean | null | Buffer | Cbor[] | Map<Cbor, Cbor> | { tag: number; value: Cbor };

/** CBOR (RFC 8949), definite lengths only: the subset a Nitro attestation document is written in. */
export function cborDecode(buf: Buffer): Cbor {
  let i = 0;
  const need = (n: number) => { if (n > buf.length - i) throw new Error('the CBOR ends early'); };
  function len(ai: number): number {
    if (ai < 24) return ai;
    const size = ({ 24: 1, 25: 2, 26: 4, 27: 8 } as Record<number, number>)[ai];
    if (!size) throw new Error('indefinite or reserved CBOR lengths are not accepted');
    need(size);
    const v = size === 8 ? buf.readBigUInt64BE(i) : BigInt(buf.readUIntBE(i, size));
    i += size;
    if (v > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error('a CBOR number is too large');
    return Number(v);
  }
  function item(depth: number): Cbor {
    if (depth > 16) throw new Error('the CBOR is nested too deeply');
    need(1);
    const b = buf[i++]!, major = b >> 5, ai = b & 31;
    if (major === 0) return len(ai);
    if (major === 1) return -1 - len(ai);
    if (major === 2 || major === 3) {
      const n = len(ai);
      need(n);
      const v = Buffer.from(buf.subarray(i, i + n));
      i += n;
      return major === 2 ? v : new TextDecoder('utf-8', { fatal: true }).decode(v);
    }
    if (major === 4) { const n = len(ai); need(n); const a: Cbor[] = []; for (let k = 0; k < n; k++) a.push(item(depth + 1)); return a; }
    if (major === 5) {
      const n = len(ai);
      need(n * 2);
      const m = new Map<Cbor, Cbor>();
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

export function cborEncode(v: Cbor): Buffer {
  const head = (major: number, n: number) => {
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
  if (v && typeof v === 'object' && 'tag' in v && Number.isSafeInteger(v.tag)) return Buffer.concat([head(6, v.tag), cborEncode(v.value)]);
  throw new Error('a value CBOR here cannot carry');
}

export interface Attested {
  moduleId: string;
  /** Milliseconds since the epoch, as the document states it. */
  timestamp: number;
  /** Register number to lower-case hex. */
  pcrs: Record<number, string>;
  publicKey: Buffer | null;
  nonce: Buffer | null;
  userData: Buffer | null;
}

export function verifyNitroAttestation(doc: Buffer, { rootFingerprint256 = NITRO_ROOT_SHA256, now }: { rootFingerprint256?: string; now: number }): Attested {
  let cose = cborDecode(doc);
  if (cose && typeof cose === 'object' && !Buffer.isBuffer(cose) && !Array.isArray(cose) && !(cose instanceof Map) && cose.tag === 18) cose = cose.value;
  if (!Array.isArray(cose) || cose.length !== 4) throw new Error('the document is not COSE_Sign1');
  const [protectedBytes, , payload, signature] = cose;
  if (!Buffer.isBuffer(protectedBytes) || !Buffer.isBuffer(payload) || !Buffer.isBuffer(signature)) throw new Error('the document is not COSE_Sign1');
  const prot = cborDecode(protectedBytes);
  if (!(prot instanceof Map) || prot.get(1) !== -35) throw new Error('the document is not signed with ES384');
  const body = cborDecode(payload);
  if (!(body instanceof Map)) throw new Error("the document's payload is not a map");
  const get = <T>(k: string, check: (v: unknown) => boolean, what: string): T => { const v = body.get(k); if (!check(v)) throw new Error(`the document's ${k} is not ${what}`); return v as T; };
  const optionalBytes = (v: unknown) => v === undefined || v === null || Buffer.isBuffer(v);
  const moduleId = get<string>('module_id', (v) => typeof v === 'string' && v.length > 0, 'a module id');
  const timestamp = get<number>('timestamp', (v) => Number.isSafeInteger(v) && (v as number) > 0, 'a time');
  get('digest', (v) => v === 'SHA384', 'SHA384');
  const pcrMap = get<Map<Cbor, Cbor>>('nitrotpm_pcrs', (v) => v instanceof Map && v.size > 0, 'a PCR map');
  const certificate = get<Buffer>('certificate', (v) => Buffer.isBuffer(v), 'a certificate');
  const cabundle = get<Buffer[]>('cabundle', (v) => Array.isArray(v) && v.length > 0 && v.every((x) => Buffer.isBuffer(x)), 'a CA bundle');
  for (const k of ['public_key', 'user_data', 'nonce']) get(k, optionalBytes, 'bytes');
  const pcrs: Record<number, string> = {};
  for (const [k, v] of pcrMap) {
    if (typeof k !== 'number' || !Number.isSafeInteger(k) || k < 0 || k > 31 || !Buffer.isBuffer(v) || v.length !== 48) throw new Error('a PCR in the document is not a SHA-384 register');
    pcrs[k] = v.toString('hex');
  }
  const chain = [...cabundle, certificate].map((der) => new crypto.X509Certificate(der));
  if (chain[0]!.fingerprint256 !== rootFingerprint256) throw new Error("the document's CA bundle does not start at AWS's Nitro attestation root");
  for (let k = 0; k < chain.length; k++) {
    const c = chain[k]!;
    if (now < Date.parse(c.validFrom) || now > Date.parse(c.validTo)) throw new Error(`certificate ${k} in the document's chain is not in date`);
    if (k < chain.length - 1 && !c.ca) throw new Error(`certificate ${k} in the document's chain is not a CA`);
    if (k > 0 && !(c.checkIssued(chain[k - 1]!) && c.verify(chain[k - 1]!.publicKey))) throw new Error(`certificate ${k} in the document's chain is not issued by the one before it`);
  }
  const toSign = cborEncode(['Signature1', protectedBytes, Buffer.alloc(0), payload]);
  if (!crypto.verify('sha384', toSign, { key: chain[chain.length - 1]!.publicKey, dsaEncoding: 'ieee-p1363' }, signature)) throw new Error("the document's signature does not verify");
  const bytes = (k: string) => { const v = body.get(k); return Buffer.isBuffer(v) ? v : null; };
  return { moduleId, timestamp, pcrs, publicKey: bytes('public_key'), nonce: bytes('nonce'), userData: bytes('user_data') };
}
