/**
 * The key-use log (docs/plans/cells-master-key.md 1.5): every hand-off, recovery, guard trip and count of data keys made
 * and opened, written by the holder that did it to the cell's backup bucket under keyuse/, which replicates into the
 * Object-Locked copy, where COMPLIANCE retention keeps Diolog from deleting it. The company's admin app reads it there.
 *
 * Each holder process makes a P-256 key in memory, and its first object (sequence 0) carries a NitroTPM document over
 * that key's digest, so the log's signer is a measured holder on the company's binding. Every later object is a batch of
 * entries naming the digest of the object before it, signed with that key: a batch removed, reordered or altered breaks
 * the chain. A batch that could not be written is retried as the same signed bytes, so an attempt that landed with its
 * answer lost is recognised when its retry finds the object already there (each object is created, never replaced).
 *
 *   keyuse/<cell>/<instance>/<started>/<sequence>.json   { "body": <base64 JSON>, "signature": <base64 DER> }
 */
import crypto from 'node:crypto';

const MAX_PENDING = 50_000;
/** How long the oldest entry may wait unwritten before the holder stops using the key (decision 2026-11-30-cells-key-use-log-stall). */
export const STALL_MS = 15 * 60_000;
// Room kept under MAX_PENDING for the stall and resume lines, so a full buffer still records why it stopped.
const RESERVE = 16;

export function attestationUserData(cellId: string, publicKeySpki: Buffer): Buffer {
  return crypto.createHash('sha256').update(`diolog-key-use-log/v1|${cellId}|${publicKeySpki.toString('base64')}`).digest();
}

export function createKeyUseLog(config: { cellId: string; instance: string; role: string }, deps: {
  now(): number;
  /** `nitro-tpm-attest --user-data <digest>`: a document binding this process's log key to the node. */
  attest(userData: Buffer): Promise<Buffer>;
  /** Creates the object if none is there ('created'); 'exists' when one already is, which is never overwritten. */
  put(key: string, body: string): Promise<'created' | 'exists'>;
  get(key: string): Promise<string>;
}) {
  if (!/^[a-z0-9]([a-z0-9-]{0,38}[a-z0-9])?$/.test(config.cellId)) throw new Error(`${config.cellId} is not a cell id`);
  if (!/^i-[0-9a-f]{8,17}$/.test(config.instance)) throw new Error(`${config.instance} is not an instance id`);
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const spki = publicKey.export({ type: 'spki', format: 'der' });
  const started = new Date(deps.now()).toISOString().replace(/[:.]/g, '-');
  const prefix = `keyuse/${config.cellId}/${config.instance}/${started}`;
  let sequence = 0, previous = '', pending: Array<Record<string, unknown>> = [], dropped = 0, writing: Promise<void> | null = null;
  // The signed batch being written: kept, byte for byte, until it lands.
  let inflight: { key: string; object: string } | null = null;
  let landedAt: number | null = null;
  // When the oldest entry not yet landed was appended: the in-flight batch's, else the first pending one's.
  let inflightSince: number | null = null, pendingSince: number | null = null;
  let stalled = false;
  // Set when the log's next name holds an object this holder did not write: tampering, so the key stops at once.
  let diverted: string | null = null;
  // Entries appended and entries landed, so a caller can wait for its own entry to land.
  let appended = 0, landed = 0, inflightCount = 0;

  function seal(body: Record<string, unknown>): { key: string; object: string } {
    const bytes = Buffer.from(JSON.stringify(body));
    return { key: `${prefix}/${String(sequence).padStart(8, '0')}.json`,
      object: JSON.stringify({ body: bytes.toString('base64'), signature: crypto.sign('sha256', bytes, privateKey).toString('base64') }) };
  }

  async function land(): Promise<void> {
    const { key, object } = inflight!;
    if (await deps.put(key, object) === 'exists' && await deps.get(key) !== object) {
      diverted = `${key} holds an object this holder did not write; the log cannot go on from it`;
      throw new Error(diverted);
    }
    previous = crypto.createHash('sha256').update(object).digest('hex');
    sequence++;
    inflight = null;
    inflightSince = null;
    landed += inflightCount;
    inflightCount = 0;
    landedAt = deps.now();
    if (stalled) {
      stalled = false;
      record({ event: 'key-use-log-resumed', at: new Date(landedAt).toISOString() });
    }
  }

  function record(entry: Record<string, unknown>): void {
    if (!pending.length) pendingSince = deps.now();
    pending.push(entry);
    appended++;
  }

  /**
   * Why the holder must stop using the key, or null: the oldest unwritten entry has waited STALL_MS, or the buffer is
   * full. An idle holder with nothing pending never stalls. The first time it does, the stall is itself logged.
   */
  function stallReason(): string | null {
    if (diverted) return diverted;
    const oldest = inflightSince ?? pendingSince;
    const late = oldest !== null && deps.now() - oldest >= STALL_MS;
    const full = pending.length >= MAX_PENDING - RESERVE;
    if (!late && !full) return null;
    if (!stalled) {
      stalled = true;
      record({ event: 'key-use-log-stalled', at: new Date(deps.now()).toISOString(), ...(oldest !== null ? { oldestUnwritten: new Date(oldest).toISOString() } : {}), pending: pending.length });
    }
    return late ? `the key-use log has not landed an entry for ${Math.round((deps.now() - oldest!) / 60_000)} minutes` : 'the key-use log is full';
  }

  return {
    /** The first object: the attested log key. Nothing else is written until it is. */
    async start(): Promise<void> {
      const document = await deps.attest(attestationUserData(config.cellId, spki));
      inflight = seal({ v: '1', cell: config.cellId, instance: config.instance, role: config.role, sequence: 0, startedAt: new Date(deps.now()).toISOString(),
        publicKey: spki.toString('base64'), document: document.toString('base64') });
      await land();
    },
    append(entry: Record<string, unknown>): void {
      if (pending.length >= MAX_PENDING - RESERVE) { dropped++; return; }
      record(entry);
    },
    stallReason,
    /**
     * Appends an entry and resolves once it has landed (decision 2026-11-30-cells-key-use-log-stall): what moves the key
     * waits for its own record. A write that fails rejects, and the entry stays pending for the next flush.
     */
    async durable(entry: Record<string, unknown>): Promise<void> {
      record(entry);
      const target = appended;
      while (landed < target) {
        if (writing) await writing;
        else await this.flush();
      }
    },
    /**
     * Writes what is pending as one batch. A batch that fails is retried as it was signed before anything newer is
     * written, and entries appended meanwhile wait for the batch after it.
     */
    async flush(): Promise<void> {
      if (writing) return writing;
      if (!sequence) return;
      if (!inflight) {
        if (!pending.length && !dropped) return;
        inflight = seal({ v: '1', cell: config.cellId, instance: config.instance, sequence, previous, writtenAt: new Date(deps.now()).toISOString(), entries: pending, ...(dropped ? { dropped } : {}) });
        inflightSince = pendingSince;
        inflightCount = pending.length;
        pending = []; dropped = 0; pendingSince = null;
      }
      writing = land().finally(() => { writing = null; });
      return writing;
    },
    get sequence() { return sequence; },
    /** When a batch last landed (the attested key counts), or null before the first. */
    get landedAt() { return landedAt; },
  };
}

/**
 * The admin app's check of one holder's log, objects in sequence order: the first carries a document the caller
 * verifies (nitro.ts) over the log key's digest; every later one is signed by that key and names the one before it.
 * Returns the entries, and how many were reported lost.
 */
export function verifyKeyUseLog(objects: string[], cellId: string, verifyDocument: (document: Buffer, userData: Buffer) => void): { entries: Array<Record<string, unknown>>; dropped: number } {
  if (!objects.length) throw new Error('the log has no objects');
  const open = (o: string) => {
    const x = JSON.parse(o) as { body?: string; signature?: string };
    if (typeof x.body !== 'string' || typeof x.signature !== 'string') throw new Error('a log object is not a body and a signature');
    return { bytes: Buffer.from(x.body, 'base64'), signature: Buffer.from(x.signature, 'base64') };
  };
  const head = open(objects[0]!);
  const h = JSON.parse(head.bytes.toString('utf8')) as { cell?: string; sequence?: number; publicKey?: string; document?: string };
  if (h.cell !== cellId || h.sequence !== 0 || typeof h.publicKey !== 'string' || typeof h.document !== 'string') throw new Error("the log's first object is not its attested key");
  const spki = Buffer.from(h.publicKey, 'base64');
  const key = crypto.createPublicKey({ key: spki, format: 'der', type: 'spki' });
  verifyDocument(Buffer.from(h.document, 'base64'), attestationUserData(cellId, spki));
  if (!crypto.verify('sha256', head.bytes, key, head.signature)) throw new Error("the log's first object is not signed by its own key");
  let previous = crypto.createHash('sha256').update(objects[0]!).digest('hex');
  const entries: Array<Record<string, unknown>> = [];
  let dropped = 0;
  objects.slice(1).forEach((o, i) => {
    const { bytes, signature } = open(o);
    if (!crypto.verify('sha256', bytes, key, signature)) throw new Error(`log object ${i + 1} is not signed by the log's key`);
    const b = JSON.parse(bytes.toString('utf8')) as { cell?: string; sequence?: number; previous?: string; entries?: unknown; dropped?: number };
    if (b.cell !== cellId || b.sequence !== i + 1 || b.previous !== previous || !Array.isArray(b.entries)) throw new Error(`log object ${i + 1} does not follow the one before it`);
    entries.push(...(b.entries as Array<Record<string, unknown>>));
    dropped += Number.isSafeInteger(b.dropped) ? b.dropped! : 0;
    previous = crypto.createHash('sha256').update(o).digest('hex');
  });
  return { entries, dropped };
}
