/**
 * The host holder's local socket (decision docs/decisions/2026-11-30-cells-held-data-volume.html; plan 1.3a). On a
 * sealed node under held custody one process holds the company's master key: diolog-holder on the host, started before
 * the data volume opens. Everything else that needs a data key asks it here, over a Unix socket in a root-only
 * directory: diolog-node-data and diolog-node-secrets for the volume's and the secrets store's keys, and the in-cluster
 * broker, after its own token and purpose checks, for the pods'.
 *
 *   GET  /status                              {holding, tripped}
 *   GET  /trust                               {sequence, trustDigest}       the verified chain head, for the node agent
 *   POST /data-key {purpose}                  {plaintext, ciphertextBlob}   a new random key, wrapped for this purpose
 *   POST /unwrap   {purpose, ciphertextBlob}  {plaintext}                   a stored key opened again
 *   GET  /support-grants                      {grants, identities}          the live support grants, for the API
 *   POST /support-use  {grant, issuer, subject, account, surface, write}   {ok}  one use, landed in the log first
 *   POST /trust        {chain}                {sequence, digest}            a chain the admin app posted to the cell
 *   GET  /trust-chain                         {chain}                       the chain file this holder reads, for the admin app
 *   POST /trust-chain/read                    {device,time,nonce,signature} the same, for a roster device's own signed read
 *   POST /device-copy  {device}               {recipient, enc, ciphertext}  a recovery copy for a phone a statement added
 *
 * The socket's permissions are its access control (only root reaches it), so it checks no caller; the cell is the
 * holder's own, never the request's. It answers 503 until the key is handed over or while the model-logging guard is
 * tripped, and 403 for a key wrapped for another cell or purpose. Uses are counted by purpose into the key-use log once
 * a minute (plan 1.5), never one line per key.
 */
import crypto from 'node:crypto';
import { chmodSync, existsSync, lstatSync, mkdirSync, unlinkSync } from 'node:fs';
import http, { type IncomingMessage, type ServerResponse } from 'node:http';
import path from 'node:path';
import { isHeldWrapped, localHeldKeys, type HeldKeys, type KeyScope } from './held.ts';
import { SUPPORT_SURFACES, type SupportGrant } from './trust-chain.ts';

const PURPOSE = /^[a-z0-9][a-z0-9-]{0,39}$/;
/**
 * The boot steps' keys (diolog-node-data, diolog-node-secrets) ask with host: true and are scoped host:<purpose>, as
 * under KMS they carry diolog:host rather than diolog:purpose: the in-cluster broker never sends host, so no pod
 * reaching the broker opens one.
 */
export const HOST_PURPOSES = ['data-volume', 'node-secrets'] as const;

export class HolderError extends Error {
  constructor(readonly status: number, message: string) {
    super(message);
    this.name = 'HolderError';
  }
}

function body(req: IncomingMessage): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    let text = '';
    req.setEncoding('utf8');
    // A posted trust chain is the one large body (the agent caps the chain file at 1 MiB).
    req.on('data', (c: string) => { text += c; if (text.length > 1_100_000) req.destroy(new Error('the request is over 1 MiB')); });
    req.on('end', () => { try { resolve(JSON.parse(text || '{}') as Record<string, unknown>); } catch { reject(new HolderError(400, 'the body is not JSON')); } });
    req.on('error', reject);
  });
}

/** The socket's request handler, apart from the listener so it can be tested on its own. */
export function holderService(config: { cellId: string }, deps: {
  masterKey: () => Buffer | null; refusal: () => string | null; log: (e: Record<string, unknown>) => void; now: () => number;
  /** The company's verified chain head (decision 2026-11-30-cells-v2-settings); none on a v1 cell. */
  trust?: () => { sequence: number; trustDigest: string | null };
  /** Support grants (decision 2026-11-30-cells-support-grants), on a v2 cell. */
  support?: {
    /** The grants in force now, and every company-provider identity a grant has named. */
    grants: () => { grants: SupportGrant[]; identities: string[] };
    /** Records one use in the key-use log, resolving once it has landed. */
    use: (line: Record<string, unknown>) => Promise<void>;
    /** Verifies a chain the admin app posted and, when it extends the one accepted, takes it. */
    post: (chainJson: string) => { sequence: number; digest: string };
    /** The chain file this holder reads: the posted one when it is longer than the bucket's (holding.ts postedChain). */
    chain?: () => string;
    /** A device of the current roster, with its signing key, its agreement key and the time its wait ends, or undefined. */
    device?: (name: string) => { publicKey?: string; agreementKey?: string; from: number } | undefined;
    /** Seals the master key to an agreement key (enrolment.ts sealCopy). */
    seal?: (recipient: string, agreementKey: string, key: Buffer) => Promise<{ recipient: string; enc: string; ciphertext: string }>;
  };
}) {
  const keys = localHeldKeys(deps.masterKey);
  const chainReads = new Map<string, number>();
  const counts = new Map<string, { made: number; opened: number }>();
  const count = (purpose: string, kind: 'made' | 'opened') => {
    const c = counts.get(purpose) ?? { made: 0, opened: 0 };
    c[kind]++;
    counts.set(purpose, c);
  };
  const scope = (purpose: unknown, host: unknown): KeyScope => {
    if (typeof purpose !== 'string' || !PURPOSE.test(purpose)) throw new HolderError(400, 'purpose is 1-40 of [a-z0-9-]');
    if (host === undefined || host === false) return { cell: config.cellId, purpose };
    if (host !== true || !(HOST_PURPOSES as readonly string[]).includes(purpose)) throw new HolderError(400, `a host key is one of ${HOST_PURPOSES.join(', ')}`);
    return { cell: config.cellId, purpose: `host:${purpose}` };
  };
  const serving = () => {
    const why = deps.refusal();
    if (why) throw new HolderError(503, `the holder is serving no keys: ${why}`);
    if (!deps.masterKey()) throw new HolderError(503, "this node has not been handed the company's master key yet");
  };
  async function supportRoute(method: string, pathname: string, read: () => Promise<Record<string, unknown>>): Promise<{ status: number; body: unknown }> {
    const support = deps.support;
    if (!support) return { status: 404, body: { error: 'this cell has no company trust chain' } };
    if (method === 'POST' && pathname === '/trust') {
      const b = await read();
      if (typeof b.chain !== 'string' || !b.chain) throw new HolderError(400, 'chain is the trust chain file, as a string');
      try {
        return { status: 200, body: support.post(b.chain) };
      } catch (error) {
        throw new HolderError(409, `the chain was not taken: ${error instanceof Error ? error.message : String(error)}`);
      }
    }
    // Only once the key is held, as for /trust: before then the floor may not be the company's newest.
    serving();
    if (method === 'GET' && pathname === '/support-grants') return { status: 200, body: support.grants() };
    // The admin app reads the chain from its own cell and checks it from the binding it pinned, so the file can come as is.
    // The admin app's own read, signed by a device of the roster in force (decision 2026-11-30-cells-chain-read): the
    // chain names the roster and the grants, so it goes only to a device that is in it and past its wait.
    if (method === 'POST' && pathname === '/trust-chain/read') {
      if (!support.chain || !support.device) return { status: 404, body: { error: 'this holder keeps no chain file' } };
      const b = await read();
      const device = checkChainRead(config.cellId, b, support.device, deps.now(), chainReads);
      return { status: 200, body: { chain: support.chain(), device } };
    }
    if (method === 'GET' && pathname === '/trust-chain') {
      if (!support.chain) return { status: 404, body: { error: 'this holder keeps no chain file' } };
      return { status: 200, body: { chain: support.chain() } };
    }
    // A phone a statement added gets its own copy once its 24-hour wait is over (decision 2026-11-30-cells-enrolment).
    // Only that phone's Secure Enclave opens it, so the copy goes to whoever asks; each one sealed is logged first.
    if (method === 'POST' && pathname === '/device-copy') {
      const b = await read();
      if (typeof b.device !== 'string' || !/^[a-z0-9][a-z0-9-]{0,39}\/[a-z0-9][a-z0-9-]{0,39}$/.test(b.device)) throw new HolderError(400, 'device is <admin>/<device>');
      const d = support.device?.(b.device);
      if (!d || !support.seal) throw new HolderError(404, `${b.device} is not a device of the company's roster`);
      if (deps.now() < d.from) throw new HolderError(403, `${b.device} is still in its 24-hour wait`);
      if (!d.agreementKey) throw new HolderError(409, `${b.device} has no agreement key for a copy`);
      const copy = await support.seal(b.device, d.agreementKey, deps.masterKey()!);
      try {
        await support.use({ event: 'device-copy', cell: config.cellId, device: b.device, at: new Date(deps.now()).toISOString() });
      } catch (error) {
        throw new HolderError(503, `the copy could not be recorded, so it is withheld: ${error instanceof Error ? error.message : String(error)}`);
      }
      return { status: 200, body: copy };
    }
    if (method !== 'POST' || pathname !== '/support-use') return { status: 404, body: { error: 'not found' } };
    const b = await read();
    const text = (v: unknown, re: RegExp) => typeof v === 'string' && re.test(v);
    if (!text(b.grant, /^[a-z0-9][a-z0-9-]{0,39}$/) || !text(b.issuer, /^https:\/\/\S{1,250}$/) || !text(b.subject, /^[\x21-\x7e]{1,255}$/)
      || !text(b.account, /^[^@\s]{1,64}@diolog\.com\.au$/i) || !(SUPPORT_SURFACES as readonly string[]).includes(b.surface as string) || typeof b.write !== 'boolean'
      || (b.operation !== undefined && !text(b.operation, /^[\x20-\x7e]{1,200}$/))) {
      throw new HolderError(400, 'a use names its grant, the staff identity and account, a surface, whether it writes, and at most an operation');
    }
    // The holder checks the use against the grant itself, so a use it records is one the company signed for.
    const grant = support.grants().grants.find((g) => g.id === b.grant);
    if (!grant) throw new HolderError(403, `grant ${String(b.grant)} is not in force`);
    if (!grant.staff.some((p) => p.issuer === b.issuer && p.subject === b.subject && p.account.toLowerCase() === String(b.account).toLowerCase())) throw new HolderError(403, 'the grant does not name this person');
    if (!grant.surfaces.includes(b.surface as never)) throw new HolderError(403, `the grant does not open ${String(b.surface)}`);
    if (b.write && grant.mode !== 'read-write') throw new HolderError(403, 'the grant is read-only');
    try {
      await support.use({ event: 'support-use', cell: config.cellId, grant: grant.id, issuer: b.issuer, subject: b.subject, account: b.account, surface: b.surface,
        write: b.write, ...(b.operation ? { operation: b.operation } : {}), at: new Date(deps.now()).toISOString() });
    } catch (error) {
      throw new HolderError(503, `the use could not be recorded, so it is refused: ${error instanceof Error ? error.message : String(error)}`);
    }
    return { status: 200, body: { ok: true } };
  }

  return {
    /** One line per purpose with what was made and opened since the last flush; nothing when nothing was. */
    flush() {
      if (!counts.size) return;
      deps.log({ event: 'data-keys', cell: config.cellId, byPurpose: Object.fromEntries([...counts].sort()), at: new Date(deps.now()).toISOString() });
      counts.clear();
    },
    async handle(method: string, pathname: string, read: () => Promise<Record<string, unknown>>): Promise<{ status: number; body: unknown }> {
      try {
        if (method === 'GET' && pathname === '/status') return { status: 200, body: { holding: Boolean(deps.masterKey()), tripped: Boolean(deps.refusal()) } };
        // Only once the holder holds the key: before then its floor is not yet the one the company's other holder
        // handed over, so a chain prefix Diolog replayed could still read as current.
        if (method === 'GET' && pathname === '/trust') {
          if (!deps.trust) return { status: 404, body: { error: 'this cell has no company trust chain' } };
          if (!deps.masterKey()) return { status: 503, body: { error: "this node has not been handed the company's master key yet" } };
          return { status: 200, body: deps.trust() };
        }
        if (pathname === '/support-grants' || pathname === '/support-use' || pathname === '/trust' || pathname === '/trust-chain' || pathname === '/trust-chain/read' || pathname === '/device-copy') return await supportRoute(method, pathname, read);
        if (method !== 'POST' || (pathname !== '/data-key' && pathname !== '/unwrap')) return { status: 404, body: { error: 'not found' } };
        const b = await read();
        const s = scope(b.purpose, b.host);
        serving();
        if (pathname === '/data-key') {
          const out = (await keys.dataKey(s))!;
          count(s.purpose, 'made');
          return { status: 200, body: { plaintext: out.key.toString('base64'), ciphertextBlob: out.blob.toString('base64') } };
        }
        if (typeof b.ciphertextBlob !== 'string' || !/^[A-Za-z0-9+/]+={0,2}$/.test(b.ciphertextBlob) || b.ciphertextBlob.length > 8192) {
          throw new HolderError(400, 'ciphertextBlob is a base64 wrapped key');
        }
        const blob = Buffer.from(b.ciphertextBlob, 'base64');
        if (!isHeldWrapped(blob)) throw new HolderError(400, 'the stored key is not one wrapped under the master key');
        let key: Buffer;
        try {
          key = (await keys.unwrap(s, blob))!;
        } catch {
          throw new HolderError(403, 'the key was not wrapped for this cell and purpose');
        }
        count(s.purpose, 'opened');
        return { status: 200, body: { plaintext: key.toString('base64') } };
      } catch (error) {
        if (error instanceof HolderError) return { status: error.status, body: { error: error.message } };
        return { status: 500, body: { error: 'the holder failed' } };
      }
    },
  };
}

/**
 * Listens on the socket, in a directory only root may enter, removing a stale socket left by an earlier run. Resolves
 * once the socket itself is 0600; until then only the directory's 0700 stands between it and other users.
 */
export async function listenHolderSocket(socket: string, service: ReturnType<typeof holderService>): Promise<http.Server> {
  const dir = path.dirname(socket);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  if (lstatSync(dir).isSymbolicLink()) throw new Error(`${dir} is a link`);
  chmodSync(dir, 0o700);
  if (existsSync(socket)) unlinkSync(socket);
  const server = http.createServer(async (req: IncomingMessage, res: ServerResponse) => {
    const pathname = (req.url ?? '').split('?')[0]!;
    const out = await service.handle(req.method ?? '', pathname, () => body(req));
    res.writeHead(out.status, { 'content-type': 'application/json' });
    res.end(JSON.stringify(out.body));
  });
  server.headersTimeout = 5000;
  server.requestTimeout = 10000;
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(socket, () => { chmodSync(socket, 0o600); resolve(); });
  });
  setInterval(() => service.flush(), 60_000).unref();
  return server;
}

/** The in-cluster broker's side: the host holder's keys, over its socket. */
/** The broker's client for the holder's support routes (decision 2026-11-30-cells-support-grants). */
export function socketSupport(socket: string) {
  const call = (method: 'GET' | 'POST', pathname: string, payload?: unknown): Promise<{ status: number; body: Record<string, unknown> }> => new Promise((resolve, reject) => {
    const data = payload === undefined ? '' : JSON.stringify(payload);
    const req = http.request({ socketPath: socket, path: pathname, method, timeout: 20_000,
      headers: { 'content-type': 'application/json', 'content-length': Buffer.byteLength(data) } }, (res) => {
      let text = '';
      res.setEncoding('utf8');
      res.on('data', (c: string) => { if (text.length < 1_100_000) text += c; });
      res.on('end', () => {
        try { resolve({ status: res.statusCode ?? 0, body: JSON.parse(text) as Record<string, unknown> }); } catch { reject(new Error('the holder did not answer JSON')); }
      });
    });
    req.on('timeout', () => req.destroy(new Error('the holder did not answer in 20 seconds')));
    req.on('error', reject);
    req.end(data);
  });
  return {
    grants: () => call('GET', '/support-grants'),
    use: (line: Record<string, unknown>) => call('POST', '/support-use', line),
    post: (chain: string) => call('POST', '/trust', { chain }),
    chain: () => call('GET', '/trust-chain'),
    deviceCopy: (device: string) => call('POST', '/device-copy', { device }),
    readChain: (request: Record<string, unknown>) => call('POST', '/trust-chain/read', request),
  };
}

/** What a device signs to read its company's chain from the cell (decision 2026-11-30-cells-chain-read). */
export function chainReadMessage(cellId: string, device: string, time: number, nonce: string): Buffer {
  return Buffer.from(`diolog-chain-read/v1|${cellId}|${device}|${time}|${nonce}`, 'utf8');
}

/** How far a read's time may be from the holder's clock, and how long its nonce is remembered. */
export const CHAIN_READ_SKEW_MS = 5 * 60_000;

/**
 * A chain read is answered only for a device of the roster in force, past its 24-hour wait, over a time within five
 * minutes of this holder's and a nonce it has not seen in that window. Returns the device; throws a HolderError.
 */
export function checkChainRead(cellId: string, b: Record<string, unknown>, device: (name: string) => { publicKey?: string; from: number } | undefined,
  now: number, seen: Map<string, number>): string {
  const { device: name, time, nonce, signature } = b;
  if (typeof name !== 'string' || !/^[a-z0-9][a-z0-9-]{0,39}\/[a-z0-9][a-z0-9-]{0,39}$/.test(name)) throw new HolderError(400, 'device is <admin>/<device>');
  if (!Number.isSafeInteger(time)) throw new HolderError(400, 'time is milliseconds since 1970');
  if (typeof nonce !== 'string' || !/^[A-Za-z0-9_-]{22,64}$/.test(nonce)) throw new HolderError(400, 'nonce is 16 to 48 random bytes, base64url');
  if (typeof signature !== 'string' || !/^[A-Za-z0-9+/]{40,200}={0,2}$/.test(signature)) throw new HolderError(400, 'signature is a base64 DER ECDSA signature');
  if (Math.abs(now - (time as number)) > CHAIN_READ_SKEW_MS) throw new HolderError(403, "the read's time is more than five minutes from the node's clock");
  const d = device(name);
  if (!d?.publicKey) throw new HolderError(403, `${name} is not a device of the company's roster`);
  if (now < d.from) throw new HolderError(403, `${name} is still in its 24-hour wait`);
  const key = crypto.createPublicKey({ key: Buffer.from(d.publicKey, 'base64'), format: 'der', type: 'spki' });
  if (!crypto.verify('sha256', chainReadMessage(cellId, name, time as number, nonce), key, Buffer.from(signature, 'base64'))) throw new HolderError(403, `the read is not signed by ${name}`);
  for (const [n, t] of seen) if (now - t > 2 * CHAIN_READ_SKEW_MS) seen.delete(n);
  if (seen.has(nonce)) throw new HolderError(403, 'this read was answered before');
  // Bounded: only verified reads are remembered, and each lives ten minutes, so a full set means a flood of real reads.
  if (seen.size >= 10_000) throw new HolderError(429, 'too many chain reads; try again in a few minutes');
  seen.set(nonce, now);
  return name;
}

export function socketHeldKeys(socket: string): HeldKeys {
  const call = (pathname: string, payload: unknown): Promise<{ status: number; body: Record<string, string> }> => new Promise((resolve, reject) => {
    const data = JSON.stringify(payload);
    const req = http.request({ socketPath: socket, path: pathname, method: 'POST', timeout: 10_000,
      headers: { 'content-type': 'application/json', 'content-length': Buffer.byteLength(data) } }, (res) => {
      let text = '';
      res.setEncoding('utf8');
      res.on('data', (c: string) => { if (text.length < 65536) text += c; });
      res.on('end', () => {
        try { resolve({ status: res.statusCode ?? 0, body: JSON.parse(text) as Record<string, string> }); } catch { reject(new Error('the holder did not answer JSON')); }
      });
    });
    req.on('timeout', () => req.destroy(new Error('the holder did not answer in 10 seconds')));
    req.on('error', reject);
    req.end(data);
  });
  const outcome = (r: { status: number; body: Record<string, string> }) => {
    if (r.status === 503) return null;
    if (r.status === 403) throw new HolderError(403, r.body.error ?? 'refused');
    if (r.status !== 200) throw new Error(`the holder answered ${r.status}: ${r.body.error ?? ''}`);
    return r.body;
  };
  return {
    async dataKey(scope) {
      const b = outcome(await call('/data-key', { purpose: scope.purpose }));
      return b ? { key: Buffer.from(b.plaintext ?? '', 'base64'), blob: Buffer.from(b.ciphertextBlob ?? '', 'base64') } : null;
    },
    async unwrap(scope, blob) {
      const b = outcome(await call('/unwrap', { purpose: scope.purpose, ciphertextBlob: blob.toString('base64') }));
      return b ? Buffer.from(b.plaintext ?? '', 'base64') : null;
    },
  };
}
