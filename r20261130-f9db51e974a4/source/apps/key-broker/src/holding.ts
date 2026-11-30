/**
 * What every holder of a company's master key runs, on the cell's node and on its keeper (docs/plans/cells-master-key.md
 * 1.2-1.5; decisions 2026-11-30-cells-keeper and -trust-freshness): the model-logging guard, the holder and its
 * hand-off routes, and the newcomer's fetch of the key from its peers. main.ts (the node's broker) and keeper.ts (the
 * keeper, which runs nothing else) both build on these, so the two cannot drift apart.
 */
import { appendFileSync, readFileSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import type { IncomingMessage, ServerResponse } from 'node:http';
import https from 'node:https';
import { BedrockClient, GetModelInvocationLoggingConfigurationCommand } from '@aws-sdk/client-bedrock';
import { CloudTrailClient, LookupEventsCommand } from '@aws-sdk/client-cloudtrail';
import { requestKeyFromBinding, retryTempFail } from './attest.ts';
import { run } from './exec.ts';
import { createHolder, HandoffRefused, receiveMasterKey } from './handoff.ts';
import { createModelLoggingGuard } from './model-logging.ts';
import { verifyNitroAttestation } from './nitro.ts';
import { statementDigest, statementReader, verifyTrustStatement } from './trust-statement.ts';
import { checkReleaseEntries, pinnedLogKeys, type LogKeys } from './release-log.ts';
import { verifyTrustChain, type BindingV2 } from './trust-chain.ts';

export function need(name: string): string {
  const v = process.env[name]?.trim();
  if (!v) throw new Error(`${name} is required`);
  return v;
}

/**
 * One line in the key-use log (plan 1.5): stdout, and the log file when one is named. It never carries a key. Each line
 * names the holder's role and instance, so a hand-off to the keeper and one to the node read differently.
 */
type Sink = { append(line: Record<string, unknown>): void; durable(line: Record<string, unknown>): Promise<void> };
let sink: Sink | null = null;
/** Where key-use lines go besides stdout: the holder's signed log in the cell's locked bucket (key-use-log.ts). */
export function setKeyUseSink(f: Sink): void { sink = f; }

function keyUseRecord(entry: Record<string, unknown>): Record<string, unknown> {
  const holder = { role: process.env.HOLDER_ROLE?.trim() || 'node', ...(process.env.HOLDER_INSTANCE?.trim() ? { instance: process.env.HOLDER_INSTANCE.trim() } : {}) };
  return { keyUse: true, holder, ...entry };
}

/**
 * A line for what moves the key (a hand-off given, a recovery taken): resolves only once it has landed in the signed
 * log, so the key never moves with its record still in memory (decision 2026-11-30-cells-key-use-log-stall).
 */
export async function keyUseDurably(entry: Record<string, unknown>): Promise<void> {
  const record = keyUseRecord(entry);
  if (sink) await sink.durable(record);
  echo(record);
}

export function keyUse(entry: Record<string, unknown>): void {
  const record = keyUseRecord(entry);
  sink?.append(record);
  echo(record);
}

function echo(record: Record<string, unknown>): void {
  const line = JSON.stringify(record);
  process.stdout.write(`${line}\n`);
  const file = process.env.KEY_USE_LOG?.trim();
  if (file) appendFileSync(file, `${line}\n`, { mode: 0o600 });
}

/** The model-logging guard (plan 3.4), checked now and then every 30 seconds, in each region the cell's model calls use. */
export async function startGuard(cellId: string, region: string, regions?: () => string[]) {
  const guard = createModelLoggingGuard({
    cellId, startedAt: Date.now(),
    regions: regions ?? (process.env.MODEL_REGIONS ?? region).split(',').map((r) => r.trim()).filter(Boolean),
  }, {
    now: () => Date.now(),
    loggingConfigured: async (r) => Boolean((await new BedrockClient({ region: r }).send(new GetModelInvocationLoggingConfigurationCommand({}))).loggingConfig),
    events: async (r, name, since) => ((await new CloudTrailClient({ region: r }).send(new LookupEventsCommand({
      LookupAttributes: [{ AttributeKey: 'EventName', AttributeValue: name }], StartTime: since, MaxResults: 50,
    }))).Events ?? []).map((e) => ({ eventTime: e.EventTime ?? new Date(0), eventName: e.EventName ?? name })),
    log: keyUse,
  });
  await guard.check();
  setInterval(() => { void guard.check(); }, 30_000).unref();
  return guard;
}

export type Statement = ReturnType<typeof statementReader>;

/** JSON with every object's keys sorted and no spaces: the binding's canonical form, as diolog-node-bind writes it. */
export function canonicalJson(v: unknown): string {
  if (Array.isArray(v)) return `[${v.map(canonicalJson).join(',')}]`;
  if (v && typeof v === 'object') return `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${canonicalJson((v as Record<string, unknown>)[k])}`).join(',')}}`;
  return JSON.stringify(v);
}

/**
 * A chain the admin app posted to the cell (decision 2026-11-30-cells-support-grants), kept in memory and read whenever
 * it is longer than the file the node agent refreshes from Diolog's bucket, so that refresh cannot roll back a
 * revocation the cell was given directly. A post is taken only when the reader verifies it and nothing longer is in force.
 */
export function postedChain(readFile: () => string) {
  let posted: string | null = null;
  const length = (json: string) => { try { const c = (JSON.parse(json) as { chain?: unknown }).chain; return Array.isArray(c) ? c.length : 0; } catch { return 0; } };
  return {
    read(): string {
      let file: string;
      try {
        file = readFile();
      } catch (error) {
        // Before the bucket's copy first arrives (a cell just enrolled) the posted chain is the only one.
        if (posted) return posted;
        throw error;
      }
      return posted && length(posted) > length(file) ? posted : file;
    },
    take(chainJson: string, statement: () => { sequence: number; digest: string }): { sequence: number; digest: string } {
      const before = posted;
      posted = chainJson;
      try {
        const s = statement();
        if (length(chainJson) < s.sequence) throw new Error(`a longer chain is already in force (sequence ${s.sequence})`);
        return { sequence: s.sequence, digest: s.digest };
      } catch (error) {
        posted = before;
        throw error;
      }
    },
  };
}

/**
 * The company's trust statement, by its binding: a v1 binding's settings key signs one statement; a v2 binding's
 * founding roster starts a chain of them (decision 2026-11-30-cells-held-binding). Either way, a statement that accepts
 * a release without a valid entry in the public log is refused (plan 2.2), against the keys the image pins.
 */
export function readerForBinding(bindingJson: string, cellId: string, read: () => string, now: () => number, logKeys: LogKeys = pinnedLogKeys()): Statement {
  const outer = JSON.parse(bindingJson) as { binding?: { v?: string } };
  if (outer.binding?.v === '2') {
    const binding = outer.binding as BindingV2;
    const canonical = Buffer.from(`diolog-binding-v2:${canonicalJson(binding)}`, 'utf8');
    // Statements in the first chain this holder reads are history; one that appears later was first seen now.
    const seen = new Map<string, number>();
    let started = false;
    return statementReader(read, (file) => {
      const out = verifyTrustChain(file, binding, canonical, cellId, now(), (d) => seen.get(d));
      checkReleaseEntries(out.releases, logKeys, `the company's statement ${out.sequence}`);
      for (const d of out.chain) if (started && !seen.has(d)) seen.set(d, now());
      started = true;
      return out;
    });
  }
  const companyKey = requestKeyFromBinding(bindingJson, cellId);
  return statementReader(read, (file) => {
    const out = { ...verifyTrustStatement(file, companyKey, cellId), digest: statementDigest(file) };
    checkReleaseEntries(out.releases, logKeys, "the company's trust statement");
    return out;
  });
}

/**
 * This holder: its own measurements (a document over a nonce of its own), so it hands the key only to nodes bound as it
 * is, on releases at or above its own. The accepted releases and the key check come only from the company's trust
 * statement, verified each time it is read against the settings key in the node's binding.
 */
export async function startHolder(cellId: string, bindingJson: string, key: { get(): Buffer | null }, refusal: () => string | null, reader?: Statement) {
  const statement = reader ?? readerForBinding(bindingJson, cellId, () => readFileSync(need('TRUST_STATEMENT_FILE'), 'utf8'), () => Date.now());
  const own = verifyNitroAttestation(await retryTempFail(() => run('nitro-tpm-attest', ['--nonce', '/dev/stdin'], randomBytes(32))), { now: Date.now() });
  const ownRelease = statement().releases.find((r) => r.pcr4 === own.pcrs[4] && r.pcr12 === own.pcrs[12]);
  if (!ownRelease) throw new Error('this node runs no release the company accepted, so it holds no key');
  const holder = createHolder({ cellId, pcr15: own.pcrs[15] ?? '', ownRelease: ownRelease.id }, {
    // A tripped model-logging guard stops hand-offs as well as data keys.
    now: () => Date.now(), releases: () => statement().releases, masterKey: () => (refusal() ? null : key.get()), log: keyUseDurably,
    // The holder's newest accepted trust set, read and verified now, travels with the key.
    floor: () => { const s = statement(); return { sequence: s.sequence, digest: s.digest }; },
  });
  return { holder, ownRelease: ownRelease.id, statement };
}

/**
 * A peer's hand-off endpoint. Its TLS certificate is not checked: the answer is sealed to this node's attested key and
 * checked against the company's key check, so neither its secrecy nor its authenticity rests on the channel.
 */
function peerJson(peer: string, pathname: string, body?: unknown): Promise<Record<string, string>> {
  return new Promise((resolve, reject) => {
    const data = body === undefined ? undefined : JSON.stringify(body);
    const req = https.request(new URL(pathname, peer), { method: data ? 'POST' : 'GET', rejectUnauthorized: false, timeout: 10_000,
      headers: data ? { 'content-type': 'application/json', 'content-length': Buffer.byteLength(data) } : {} }, (res) => {
      let text = '';
      res.setEncoding('utf8');
      res.on('data', (c: string) => { if (text.length < 65536) text += c; });
      res.on('end', () => {
        if (res.statusCode !== 200) return reject(new Error(`${peer}${pathname} answered ${res.statusCode}: ${text.slice(0, 200)}`));
        try { resolve(JSON.parse(text) as Record<string, string>); } catch { reject(new Error(`${peer}${pathname} did not answer JSON`)); }
      });
    });
    req.on('timeout', () => req.destroy(new Error(`${peer} did not answer in 10 seconds`)));
    req.on('error', reject);
    req.end(data);
  });
}

/**
 * The other holders to ask: HOLDER_PEERS_FILE, one https URL a line, which diolog-node-agent rewrites as instances are
 * replaced, read again each round; HOLDER_PEERS (comma-separated) when no file is named.
 */
export function currentPeers(): string[] {
  const file = process.env.HOLDER_PEERS_FILE?.trim();
  let text = process.env.HOLDER_PEERS ?? '';
  if (file) {
    try { text = readFileSync(file, 'utf8'); } catch { text = ''; }
  }
  return text.split(/[\s,]+/).map((p) => p.trim()).filter((p) => /^https:\/\/[a-z0-9.-]+:\d{1,5}$/.test(p));
}

/** A holder with no key asks its peers in turn until one hands the key over; until then it holds none. */
export async function fetchMaster(cellId: string, ownRelease: string, statement: Statement, key: { set(k: Buffer): void }): Promise<void> {
  let said = false;
  for (;;) {
    const peers = currentPeers();
    if (!peers.length && !said) {
      process.stdout.write('no other holder is running: this one waits for a peer, the first enrolment or a recovery\n');
      said = true;
    }
    for (const peer of peers) {
      try {
        const got = await receiveMasterKey(cellId, ownRelease, statement().masterKeyCheck, {
          nonce: async () => Buffer.from((await peerJson(peer, '/handoff/nonce')).nonce ?? '', 'base64'),
          attest: (spki, nonce) => retryTempFail(() => run('nitro-tpm-attest', ['--public-key', '/dev/stdin', '--nonce', '/dev/fd/3'], spki, nonce)),
          handOff: async (doc) => {
            const a = await peerJson(peer, '/handoff', { document: doc.toString('base64') });
            return { release: a.release ?? '', enc: Buffer.from(a.enc ?? '', 'base64'), ciphertext: Buffer.from(a.ciphertext ?? '', 'base64') };
          },
        });
        // Start from the holder's floor, and keep the key only if this node's own statement is not older than it.
        statement.raise(got.floor);
        statement();
        // The receipt lands in this node's own log before it takes the key.
        await keyUseDurably({ event: 'received', cell: cellId, from: peer, release: ownRelease, floor: got.floor.sequence, at: new Date().toISOString() });
        key.set(got.key);
        return;
      } catch (error) {
        process.stderr.write(`${new Date().toISOString()} the key was not handed over by ${peer}: ${error instanceof Error ? error.message : String(error)}\n`);
      }
    }
    await new Promise((r) => setTimeout(r, 30_000));
  }
}

const reply = (res: ServerResponse, status: number, body: unknown) => {
  res.writeHead(status, { 'content-type': 'application/json' });
  res.end(JSON.stringify(body));
};

function readJson(req: IncomingMessage): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    let text = '';
    req.setEncoding('utf8');
    req.on('data', (c: string) => { text += c; if (text.length > 16384) req.destroy(new Error('the request is over 16 KiB')); });
    req.on('end', () => { try { resolve(JSON.parse(text || '{}') as Record<string, unknown>); } catch { reject(new HandoffRefused('the body is not JSON')); } });
    req.on('error', reject);
  });
}

/** The hand-off routes (`GET /handoff/nonce`, `POST /handoff`), 20 requests a minute per address. */
export function handoffRoutes(holder: ReturnType<typeof createHolder>) {
  const calls = new Map<string, number[]>();
  return async (req: IncomingMessage, res: ServerResponse, pathname: string) => {
    try {
      const who = req.socket.remoteAddress ?? 'unknown', t = Date.now();
      const recent = (calls.get(who) ?? []).filter((x) => t - x < 60_000);
      if (recent.length >= 20) return reply(res, 429, { error: 'too many hand-off requests from this address this minute' });
      recent.push(t);
      calls.set(who, recent);
      if (req.method === 'GET' && pathname === '/handoff/nonce') return reply(res, 200, { nonce: holder.issueNonce().toString('base64') });
      if (req.method === 'POST' && pathname === '/handoff') {
        const body = await readJson(req);
        if (typeof body.document !== 'string' || body.document.length > 16000) return reply(res, 400, { error: 'document is the base64 attestation document' });
        const out = await holder.handOff(Buffer.from(body.document, 'base64'));
        return reply(res, 200, { release: out.release, enc: out.enc.toString('base64'), ciphertext: out.ciphertext.toString('base64') });
      }
      return reply(res, 404, { error: 'not found' });
    } catch (error) {
      const status = error instanceof HandoffRefused ? 403 : 500;
      process.stderr.write(`${new Date().toISOString()} ${pathname} refused ${status}: ${error instanceof Error ? error.message : String(error)}\n`);
      return reply(res, status, { error: status === 500 ? 'the hand-off failed' : (error as Error).message });
    }
  };
}
