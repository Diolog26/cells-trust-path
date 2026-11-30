/**
 * A sealed holder of a company's master key, run by diolog-holder on the host with no Kubernetes and no KMS key
 * (docs/plans/cells-master-key.md 1.2, 1.3a; decisions 2026-11-30-cells-keeper and -held-data-volume). It holds the key
 * in memory, takes it from a peer when it has none, and hands it over on HANDOFF_PORT (8444).
 *
 * - On the keeper (HOLDER_ROLE=keeper) that is all it does.
 * - On the cell's node (HOLDER_ROLE=node) it also serves data keys on HOLDER_SOCKET, a root-only Unix socket, to the
 *   data volume, the node's secrets store and the in-cluster broker (holder-socket.ts). It starts before the data
 *   volume, which cannot open until it holds the key.
 *
 * Its TLS certificate is made here at start and never written down. Nobody verifies it: a newcomer's answer is sealed
 * to its attested key and checked against the company's key check, so the channel carries neither secrecy nor
 * authenticity for the hand-off.
 */
import https from 'node:https';
import { existsSync, readFileSync } from 'node:fs';
import { requestTarget } from './attest.ts';
import { run } from './exec.ts';
import { fetchMaster, handoffRoutes, keyUse, keyUseDurably, need, postedChain, readerForBinding, setKeyUseSink, startGuard, startHolder } from './holding.ts';
import { holderService, listenHolderSocket } from './holder-socket.ts';
import { createRecoveryReceiver } from './recovery.ts';
import { createKeyUseLog } from './key-use-log.ts';
import { GetObjectCommand, ListObjectsV2Command, PutObjectCommand, S3Client } from '@aws-sdk/client-s3';
import { createEnrolment, sealCopy, type Founders } from './enrolment.ts';
import { verifyNitroAttestation } from './nitro.ts';
import { liveGrants } from './trust-chain.ts';
import crypto from 'node:crypto';
import { HandoffRefused } from './handoff.ts';
import { retryTempFail } from './attest.ts';

/** A throwaway self-signed certificate and key for the hand-off port, from OpenSSL, held only in memory. */
async function throwawayTls(cellId: string): Promise<{ key: string; cert: string }> {
  const out = (await run('sh', ['-c', `openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 -subj "/CN=holder.${cellId}" -keyout /dev/stdout -out /dev/stdout 2>/dev/null`], Buffer.alloc(0))).toString();
  const key = /-----BEGIN PRIVATE KEY-----[\s\S]+?-----END PRIVATE KEY-----\n?/.exec(out)?.[0];
  const cert = /-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----\n?/.exec(out)?.[0];
  if (!key || !cert) throw new Error('OpenSSL made no certificate for the holder');
  return { key, cert };
}

async function main(): Promise<void> {
  const cellId = need('CELL_ID');
  if (!/^[a-z0-9]([a-z0-9-]{0,38}[a-z0-9])?$/.test(cellId)) throw new Error(`${cellId} is not a cell id`);
  if ((process.env.CONTENT_KEY_CUSTODY ?? '').trim() !== 'held') throw new Error('a holder runs only under held custody');
  const role = need('HOLDER_ROLE');
  if (role !== 'keeper' && role !== 'node') throw new Error('HOLDER_ROLE is keeper or node');
  const port = Number(need('HANDOFF_PORT'));
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('HANDOFF_PORT is a port');
  if (role === 'keeper' && process.env.HOLDER_SOCKET) throw new Error('the keeper serves no data keys, so it takes no HOLDER_SOCKET');
  let master: Buffer | null = null;
  const held = { get: () => master, set: (k: Buffer) => { master = k; } };
  // The signed key-use log (plan 1.5), in the cell's backup bucket under keyuse/, which replicates into the locked copy.
  // Started before anything that uses or hands over the key, so nothing it does goes unlogged; a holder without one
  // does not start, so taking the bucket away stops the key rather than its record.
  const logBucket = need('KEY_USE_BUCKET');
  let keyUseStall: () => string | null = () => null;
  // The one-time enrolment marker, beside the log: listed by its own key (the role may list only that) and only created.
  let enrolledMarker: { exists(): Promise<boolean>; create(body: string): Promise<'created' | 'exists'> } | null = null;
  {
    const s3 = new S3Client({ region: need('KEY_USE_REGION') });
    const log = createKeyUseLog({ cellId, instance: need('HOLDER_INSTANCE'), role }, {
      now: () => Date.now(),
      attest: (userData) => retryTempFail(() => run('nitro-tpm-attest', ['--user-data', '/dev/stdin'], userData)),
      put: async (key, body) => {
        try {
          await s3.send(new PutObjectCommand({ Bucket: logBucket, Key: key, Body: body, ContentType: 'application/json', IfNoneMatch: '*' }));
          return 'created';
        } catch (error) {
          if ((error as { $metadata?: { httpStatusCode?: number } }).$metadata?.httpStatusCode === 412) return 'exists';
          throw error;
        }
      },
      get: async (key) => {
        const body = (await s3.send(new GetObjectCommand({ Bucket: logBucket, Key: key }))).Body;
        if (!body) throw new Error(`${key} came back with no body`);
        return body.transformToString();
      },
    });
    await log.start();
    setKeyUseSink({ append: (line) => log.append(line), durable: (line) => log.durable(line) });
    keyUseStall = () => log.stallReason();
    const markerKey = `keyuse/${cellId}/enrolled.json`;
    enrolledMarker = {
      exists: async () => ((await s3.send(new ListObjectsV2Command({ Bucket: logBucket, Prefix: markerKey, MaxKeys: 1 }))).KeyCount ?? 0) > 0,
      create: async (body) => {
        try {
          await s3.send(new PutObjectCommand({ Bucket: logBucket, Key: markerKey, Body: body, ContentType: 'application/json', IfNoneMatch: '*' }));
          return 'created';
        } catch (error) {
          if ((error as { $metadata?: { httpStatusCode?: number } }).$metadata?.httpStatusCode === 412) return 'exists';
          throw error;
        }
      },
    };
    setInterval(() => { log.flush().catch((e: unknown) => process.stderr.write(`the key-use log could not be written: ${e instanceof Error ? e.message : String(e)}\n`)); }, 60_000).unref();
  }
  const bindingJson = readFileSync(need('BINDING_FILE'), 'utf8');
  const v2 = (JSON.parse(bindingJson) as { binding?: { v?: string } }).binding?.v === '2';
  // A chain the admin app posted to the cell (decision 2026-11-30-cells-support-grants) is kept in memory and read
  // whenever it is longer than the file, so the refresh from Diolog's bucket cannot roll a revocation back.
  const chainFile = postedChain(() => readFileSync(need('TRUST_STATEMENT_FILE'), 'utf8'));
  const statement = readerForBinding(bindingJson, cellId, () => chainFile.read(), () => Date.now());
  // Enrolment (decision 2026-11-30-cells-enrolment): a v2 cell with no chain yet. The node opens only the enrolment
  // routes, on the recovery port, until a founder-signed first statement commits the key it made; the keeper waits for
  // the company's chain to reach it from the bucket, then takes the key from the node by hand-off as always.
  if (v2 && !existsSync(need('TRUST_STATEMENT_FILE'))) {
    if (role === 'keeper') {
      process.stdout.write('no trust chain yet: the keeper waits for the company to enrol\n');
      while (!existsSync(need('TRUST_STATEMENT_FILE'))) await new Promise((r) => setTimeout(r, 30_000));
    } else {
      master = await enrolmentPhase(cellId, bindingJson, statement, chainFile, enrolledMarker!);
    }
  }
  // A v2 cell's guard watches the regions in the company's verified chain head, never the environment (decision
  // 2026-11-30-cells-v2-settings); read again at every check, so a statement that adds a region takes effect.
  const headRegions = () => {
    const s = statement().settings ?? {};
    const rs = s.modelRegions ?? (s.region ? [s.region] : []);
    if (!rs.length) throw new Error("the company's chain names no region for the guard");
    return rs;
  };
  const guard = v2 ? await startGuard(cellId, '', headRegions) : await startGuard(cellId, need('AWS_REGION'));
  // A tripped guard, or a key-use log that has stopped landing, stops the key's use and its hand-off alike.
  const refusal = () => guard.reason() ?? keyUseStall();
  const holding = await startHolder(cellId, bindingJson, held, refusal, statement);
  const routes = handoffRoutes(holding.holder);
  if (!master) void fetchMaster(cellId, holding.ownRelease, holding.statement, held);
  // Recovery (plan 1.8; decision 2026-11-30-cells-recovery-path): with no holder live, an admin's phone sends the key to
  // the node on its own port, sealed to a key the node attests, and only a device on the company's current roster may
  // ask. A v1 cell (KMS custody) has no roster and recovers through KMS, so it serves no recovery.
  const deviceKey = (device: string): crypto.KeyObject | undefined => {
    if (!v2) return undefined;
    // The verified chain's roster, and only a device past its 24-hour wait: a phone added an hour ago cannot recover. A
    // printed kit (`kit/<id>`) signs with its bound signing key, so one admin and a kit can recover after every phone is lost.
    const s = holding.statement() as { devices?: Record<string, { publicKey: string; from: number }>; kits?: Record<string, { signingKey: string; from: number }> };
    const kit = device.startsWith('kit/') ? s.kits?.[device.slice(4)] : undefined;
    const d = kit ? { publicKey: kit.signingKey, from: kit.from } : s.devices?.[device];
    if (!d || Date.now() < d.from) return undefined;
    return crypto.createPublicKey({ key: Buffer.from(d.publicKey, 'base64'), format: 'der', type: 'spki' });
  };
  const recovery = createRecoveryReceiver({ cellId, ownRelease: holding.ownRelease }, {
    now: () => Date.now(), holding: () => Boolean(master), log: keyUseDurably, expectedCheck: () => holding.statement().masterKeyCheck, deviceKey,
    attest: (spki, nonce) => retryTempFail(() => run('nitro-tpm-attest', ['--public-key', '/dev/stdin', '--nonce', '/dev/fd/3'], spki, nonce)),
  });
  const recoveryCalls = new Map<string, number[]>();
  const json = (res: import('node:http').ServerResponse, status: number, body: unknown) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(body)); };
  const recoveryRoute = async (req: import('node:http').IncomingMessage, res: import('node:http').ServerResponse, url: URL) => {
    const who = req.socket.remoteAddress ?? 'unknown', t = Date.now();
    const recent = (recoveryCalls.get(who) ?? []).filter((x) => t - x < 60_000);
    if (recent.length >= 6) return json(res, 429, { error: 'too many recovery requests from this address this minute' });
    recent.push(t);
    recoveryCalls.set(who, recent);
    try {
      if (req.method === 'GET' && url.pathname === '/recover/attestation') {
        const nonce = Buffer.from(url.searchParams.get('nonce') ?? '', 'base64url');
        const out = await recovery.attestation(nonce, url.searchParams.get('device') ?? '', Buffer.from(url.searchParams.get('sig') ?? '', 'base64url'));
        return json(res, 200, { document: out.document.toString('base64'), release: out.release });
      }
      if (req.method === 'POST' && url.pathname === '/recover') {
        let text = '';
        for await (const c of req) { text += c; if (text.length > 16384) return json(res, 413, { error: 'the request is over 16 KiB' }); }
        const b = JSON.parse(text || '{}') as Record<string, unknown>;
        if (typeof b.nonce !== 'string' || typeof b.enc !== 'string' || typeof b.ciphertext !== 'string') return json(res, 400, { error: 'nonce, enc and ciphertext are base64' });
        const got = await recovery.recover(Buffer.from(b.nonce, 'base64url'), Buffer.from(b.enc, 'base64'), Buffer.from(b.ciphertext, 'base64'));
        // The phone's floor, then this node's own statement read against it, before the key is kept.
        holding.statement.raise(got.floor);
        holding.statement();
        master = got.key;
        return json(res, 200, { recovered: true, release: holding.ownRelease });
      }
      return json(res, 404, { error: 'not found' });
    } catch (error) {
      const status = error instanceof HandoffRefused ? 403 : error instanceof SyntaxError ? 400 : 500;
      process.stderr.write(`${new Date().toISOString()} ${url.pathname} refused ${status}: ${error instanceof Error ? error.message : String(error)}\n`);
      return json(res, status, { error: status === 500 ? 'the recovery failed' : (error as Error).message });
    }
  };
  // The node's holder serves its data keys on the root-only socket; the keeper serves none.
  if (role === 'node') await listenHolderSocket(need('HOLDER_SOCKET'), holderService({ cellId }, { masterKey: () => master, refusal, log: keyUse, now: () => Date.now(),
    trust: () => { const s = statement(); return { sequence: s.sequence, trustDigest: s.settings?.trustDigest ?? null }; },
    ...(v2 ? { support: {
      grants: () => { const s = statement().settings ?? {}; return { grants: liveGrants(s.supportGrants, Date.now()), identities: s.supportIdentities ?? [] }; },
      use: keyUseDurably,
      device: (name: string) => (statement() as { devices?: Record<string, { publicKey: string; agreementKey?: string; from: number }> }).devices?.[name],
      seal: (recipient: string, agreementKey: string, key: Buffer) => sealCopy(cellId, recipient, agreementKey, key),
      // Taken only when the reader verifies it and it extends the accepted chain; otherwise the earlier one stands.
      post: (chainJson: string) => {
        const taken = chainFile.take(chainJson, statement);
        keyUse({ event: 'trust-chain-posted', cell: cellId, ...taken, at: new Date().toISOString() });
        return taken;
      },
      chain: () => chainFile.read(),
    } } : {}) }));
  const server = https.createServer({ ...(await throwawayTls(cellId)), minVersion: 'TLSv1.2' }, async (req, res) => {
    const url = requestTarget(req.url);
    if (!url) { res.writeHead(400, { 'content-type': 'application/json' }); return res.end(JSON.stringify({ error: 'the request target does not parse' })); }
    if (url.pathname === '/healthz' && req.method === 'GET') {
      res.writeHead(200, { 'content-type': 'application/json' });
      return res.end(JSON.stringify({ ok: true, holding: Boolean(master), tripped: Boolean(refusal()) }));
    }
    if (url.pathname.startsWith('/handoff')) return routes(req, res, url.pathname);
    res.writeHead(404, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ error: 'not found' }));
  });
  server.headersTimeout = 5000;
  server.requestTimeout = 10000;
  server.listen(port, () => process.stdout.write(`${role} holder for cell ${cellId}, hand-off on port ${port}, release ${holding.ownRelease}\n`));
  // The recovery port: on the node only, and only while it holds no key. It closes once the key arrives either way.
  const recoveryPort = Number(process.env.RECOVERY_PORT ?? '0');
  if (role === 'node' && v2 && recoveryPort && !master) {
    const rec = https.createServer({ ...(await throwawayTls(cellId)), minVersion: 'TLSv1.2' }, async (req, res) => {
      const url = requestTarget(req.url);
      if (!url) return json(res, 400, { error: 'the request target does not parse' });
      if (url.pathname === '/recover' || url.pathname === '/recover/attestation') return recoveryRoute(req, res, url);
      return json(res, 404, { error: 'not found' });
    });
    rec.headersTimeout = 5000;
    rec.requestTimeout = 10000;
    rec.listen(recoveryPort, () => process.stdout.write(`recovery open on port ${recoveryPort}: this node holds no key\n`));
    const closeOnKey = setInterval(() => {
      if (!master) return;
      clearInterval(closeOnKey);
      rec.close(() => process.stdout.write(`recovery closed on port ${recoveryPort}: this node holds the key\n`));
      rec.closeAllConnections();
    }, 1000);
  }
  const stop = () => server.close(() => process.exit(0));
  process.on('SIGTERM', stop);
  process.on('SIGINT', stop);
}

main().catch((error: unknown) => {
  process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
  process.exit(1);
});

/**
 * The node's enrolment (decision 2026-11-30-cells-enrolment): the recovery port's two enrolment routes, until a founder
 * commits the key. Resolves with the key; the holder then starts as it would after a hand-off.
 *
 *   GET  /enrol/nonce                              {nonce}                     one minute, one use, for the founder to sign
 *   POST /enrol/start  {nonce, device, signature}  {check, copies, document}   a pending key, sealed and attested
 *   POST /enrol/commit {chain}                     {enrolled, sequence}       the founder-signed chain that commits it
 */
async function enrolmentPhase(cellId: string, bindingJson: string, statement: ReturnType<typeof readerForBinding>,
  chainFile: ReturnType<typeof postedChain>, marker: { exists(): Promise<boolean>; create(body: string): Promise<'created' | 'exists'> }): Promise<Buffer> {
  const port = Number(need('RECOVERY_PORT'));
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('RECOVERY_PORT is a port');
  const binding = (JSON.parse(bindingJson) as { binding: { admins: Array<{ id: string; devices: Array<{ id: string; publicKey: string; agreementKey?: string }> }>;
    kits?: Array<{ id: string; agreementKey: string }> } }).binding;
  const founders: Founders = {
    devices: Object.fromEntries(binding.admins.flatMap((a) => a.devices.map((d) => [`${a.id}/${d.id}`, { publicKey: d.publicKey, ...(d.agreementKey ? { agreementKey: d.agreementKey } : {}) }]))),
    admins: binding.admins.length,
    kits: Object.fromEntries((binding.kits ?? []).map((k) => [k.id, { agreementKey: k.agreementKey }])),
  };
  // This node's own measurements, so the key is committed only by a statement that accepts the release it runs.
  const own = verifyNitroAttestation(await retryTempFail(() => run('nitro-tpm-attest', ['--nonce', '/dev/stdin'], crypto.randomBytes(32))), { now: Date.now() });
  const enrolment = createEnrolment({ cellId }, {
    now: () => Date.now(), holding: () => false, chainExists: () => existsSync(need('TRUST_STATEMENT_FILE')), founders: () => founders,
    attest: (nonce, userData) => retryTempFail(() => run('nitro-tpm-attest', ['--nonce', '/dev/stdin', '--user-data', '/dev/fd/3'], nonce, userData)),
    marker, log: keyUseDurably,
  });
  process.stdout.write(`no trust chain yet: enrolment open on port ${port}\n`);
  return new Promise<Buffer>((resolve) => {
    const calls = new Map<string, number[]>();
    const json = (res: import('node:http').ServerResponse, status: number, body: unknown) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(body)); };
    const server = https.createServer({ minVersion: 'TLSv1.2' }, () => undefined);
    void throwawayTls(cellId).then((tls) => {
      server.setSecureContext(tls);
      server.on('request', async (req, res) => {
        const url = requestTarget(req.url);
        if (!url) return json(res, 400, { error: 'the request target does not parse' });
        const who = req.socket.remoteAddress ?? 'unknown', t = Date.now();
        const recent = (calls.get(who) ?? []).filter((x) => t - x < 60_000);
        if (recent.length >= 6) return json(res, 429, { error: 'too many enrolment requests from this address this minute' });
        recent.push(t);
        calls.set(who, recent);
        try {
          if (req.method === 'GET' && url.pathname === '/enrol/nonce') return json(res, 200, { nonce: enrolment.nonce().toString('base64url') });
          if (req.method !== 'POST' || (url.pathname !== '/enrol/start' && url.pathname !== '/enrol/commit')) return json(res, 404, { error: 'not found' });
          let text = '';
          for await (const c of req) { text += c; if (text.length > 1_100_000) return json(res, 413, { error: 'the request is over 1 MiB' }); }
          const b = JSON.parse(text || '{}') as Record<string, unknown>;
          if (url.pathname === '/enrol/start') {
            if (typeof b.nonce !== 'string' || typeof b.device !== 'string' || typeof b.signature !== 'string') return json(res, 400, { error: 'nonce, device and signature' });
            const out = await enrolment.start(Buffer.from(b.nonce, 'base64url'), b.device, Buffer.from(b.signature, 'base64'));
            return json(res, 200, { check: out.check, copies: out.copies, document: out.document.toString('base64') });
          }
          if (typeof b.chain !== 'string') return json(res, 400, { error: 'chain is the trust chain file, as a string' });
          const taken = chainFile.take(b.chain, statement);
          const s = statement();
          if (!s.releases.some((r) => r.pcr4 === own.pcrs[4] && r.pcr12 === own.pcrs[12] && !r.revoked)) throw new HandoffRefused("the statement does not accept the release this node runs, so it would hold no key");
          const key = await enrolment.commit({ sequence: taken.sequence, masterKeyCheck: s.masterKeyCheck, digest: taken.digest });
          json(res, 200, { enrolled: true, sequence: taken.sequence });
          server.close(() => process.stdout.write(`enrolled: the key is held, enrolment closed on port ${port}\n`));
          resolve(key);
        } catch (error) {
          const status = error instanceof HandoffRefused ? 403 : error instanceof SyntaxError ? 400 : 409;
          process.stderr.write(`${new Date().toISOString()} ${url.pathname} refused ${status}: ${error instanceof Error ? error.message : String(error)}\n`);
          return json(res, status, { error: (error as Error).message });
        }
      });
      server.headersTimeout = 5000;
      server.requestTimeout = 10000;
      server.listen(port);
    });
  });
}
