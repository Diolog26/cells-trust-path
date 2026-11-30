/**
 * The broker on a cell node: an HTTP server on a Unix socket in a directory the node shares with the pods it serves
 * (infra/cells/charts/app/templates/key-broker.yaml). Its dependencies are the real ones: the NitroTPM attestation
 * tool, KMS with the node's own role, OpenSSL for the CMS envelope, and the cluster's TokenReview API.
 */
import { generateKeyPairSync, randomBytes, X509Certificate } from 'node:crypto';
import { verifyNitroAttestation } from './nitro.ts';
import { chmodSync, existsSync, readFileSync, statSync, unlinkSync } from 'node:fs';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import https from 'node:https';
import path from 'node:path';
import { createSecureContext, type SecureContext, type TLSSocket } from 'node:tls';
import { existingAcmeAccount } from './acme-account.ts';
import { AttestError, createAttestor, requestKeyFromBinding, requestTarget, retryTempFail, servedOrigin } from './attest.ts';
import { createCertifier, IDENTITY_KEYS, type IdentityInputs } from './certify.ts';
import { DecryptCommand, GenerateDataKeyCommand, KMSClient } from '@aws-sdk/client-kms';
import { BrokerError, createBroker } from './broker.ts';
import { run } from './exec.ts';
import { need } from './holding.ts';
import { socketHeldKeys, socketSupport } from './holder-socket.ts';

async function main(): Promise<void> {
  const socket = need('BROKER_SOCKET');
  const region = need('AWS_REGION');
  // kms: the content key in KMS. held: the company's master key, held only by the host's diolog-holder, which this
  // process asks over its root-only socket (docs/plans/cells-master-key.md 1.3a; holder-socket.ts).
  const custody = (process.env.CONTENT_KEY_CUSTODY ?? 'kms').trim();
  if (custody !== 'kms' && custody !== 'held') throw new Error('CONTENT_KEY_CUSTODY is kms or held');
  const config = {
    cellId: need('CELL_ID'), ...(custody === 'kms' ? { keyArn: need('CONTENT_KEY_ARN') } : { custody: 'held' as const }), audience: need('BROKER_AUDIENCE'),
    // namespace:name=purpose|purpose,namespace:name=purpose: each account and the purposes it may ask for.
    allowed: Object.fromEntries(need('BROKER_ALLOWED').split(',').map((s) => s.trim()).filter(Boolean).map((entry) => {
      const [account, purposes = ''] = entry.split('=');
      return [account!, purposes.split('|').filter(Boolean)];
    })),
    perMinute: Number(process.env.BROKER_PER_MINUTE ?? '30'),
  };
  // The key KMS encrypts to: made here, held only in this process's memory.
  const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const publicKeyDer = publicKey.export({ type: 'spki', format: 'der' });
  const privatePem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();

  const kms = new KMSClient({ region });
  const sa = '/var/run/secrets/kubernetes.io/serviceaccount';
  const apiHost = need('KUBERNETES_SERVICE_HOST');
  const apiPort = process.env.KUBERNETES_SERVICE_PORT ?? '443';
  const ca = readFileSync(`${sa}/ca.crt`);

  // The sealed public index (decision 2026-11-30-cells-query-channel): the query binding's PCR15 the release pins, and,
  // until the release log has entries (O-019), the query node may run only the release this node runs, as measured here.
  const queryPcr15File = process.env.QUERY_PCR15_FILE?.trim();
  let ownRelease: { pcr4: string; pcr12: string } | null = null;
  if (queryPcr15File) {
    const own = verifyNitroAttestation(await retryTempFail(() => run('nitro-tpm-attest', ['--nonce', '/dev/stdin'], randomBytes(32))), { now: Date.now() });
    ownRelease = { pcr4: own.pcrs[4] ?? '', pcr12: own.pcrs[12] ?? '' };
  }
  const broker = createBroker(config, {
    publicKeyDer,
    now: () => Date.now(),
    ...(queryPcr15File ? { query: {
      queryPcr15: () => {
        const v = existsSync(queryPcr15File) ? readFileSync(queryPcr15File, 'utf8').trim() : '';
        return /^[0-9a-f]{96}$/.test(v) ? v : null;
      },
      acceptRelease: (pcr4: string, pcr12: string) => Boolean(ownRelease?.pcr4) && pcr4 === ownRelease!.pcr4 && pcr12 === ownRelease!.pcr12,
    } } : {}),
    // The host holder runs the model-logging guard and answers 503 while it is tripped or holds no key.
    ...(custody === 'held' ? { held: socketHeldKeys(need('HOLDER_SOCKET')), support: socketSupport(need('HOLDER_SOCKET')) } : {}),
    // The TPM serves one document at a time; the origin attestation below asks for them too.
    attest: (der) => retryTempFail(() => run('nitro-tpm-attest', ['--public-key', '/dev/stdin'], der)),
    openEnvelope: (cms) => run('openssl', ['cms', '-decrypt', '-inform', 'DER', '-in', '/dev/stdin', '-inkey', '/dev/fd/3'], cms, privatePem),
    kms: {
      async generateDataKey({ keyId, context, attestation }) {
        const out = await kms.send(new GenerateDataKeyCommand({ KeyId: keyId, KeySpec: 'AES_256', EncryptionContext: context, Recipient: { AttestationDocument: attestation, KeyEncryptionAlgorithm: 'RSAES_OAEP_SHA_256' } }));
        if (!out.CiphertextBlob || !out.CiphertextForRecipient) throw new BrokerError(502, 'KMS returned no wrapped key or no key for this node');
        return { ciphertextBlob: Buffer.from(out.CiphertextBlob), forRecipient: Buffer.from(out.CiphertextForRecipient) };
      },
      async decrypt({ keyId, ciphertextBlob, context, attestation }) {
        const out = await kms.send(new DecryptCommand({ KeyId: keyId, CiphertextBlob: ciphertextBlob, EncryptionContext: context, Recipient: { AttestationDocument: attestation, KeyEncryptionAlgorithm: 'RSAES_OAEP_SHA_256' } }));
        if (!out.CiphertextForRecipient) throw new BrokerError(502, 'KMS returned no key for this node');
        return { forRecipient: Buffer.from(out.CiphertextForRecipient) };
      },
    },
    // The broker's own account may create TokenReviews (system:auth-delegator) and nothing else.
    review: (token, audience) => new Promise((resolve, reject) => {
      const body = JSON.stringify({ apiVersion: 'authentication.k8s.io/v1', kind: 'TokenReview', spec: { token, audiences: [audience] } });
      const req = https.request({ host: apiHost, port: apiPort, path: '/apis/authentication.k8s.io/v1/tokenreviews', method: 'POST', ca, timeout: 5000,
        headers: { authorization: `Bearer ${readFileSync(`${sa}/token`, 'utf8').trim()}`, 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) } }, (res) => {
        let text = '';
        res.setEncoding('utf8');
        res.on('data', (c: string) => { if (text.length < 65536) text += c; });
        res.on('end', () => {
          if (res.statusCode !== 201 && res.statusCode !== 200) return reject(new Error(`TokenReview answered ${res.statusCode}`));
          const s = (JSON.parse(text) as { status?: { authenticated?: boolean; audiences?: string[]; user?: { username?: string } } }).status;
          const m = /^system:serviceaccount:([a-z0-9-]+):([a-z0-9-]+)$/.exec(s?.user?.username ?? '');
          resolve(s?.authenticated && s.audiences?.includes(audience) && m ? { serviceAccount: `${m[1]}:${m[2]}` } : null);
        });
      });
      req.on('timeout', () => req.destroy(new Error('TokenReview did not answer in 5 seconds')));
      req.on('error', reject);
      req.end(body);
    }),
  });

  const reply = (res: ServerResponse, status: number, body: unknown) => {
    res.writeHead(status, { 'content-type': 'application/json' });
    res.end(JSON.stringify(body));
  };
  const readJson = (req: IncomingMessage): Promise<Record<string, unknown>> => new Promise((resolve, reject) => {
    let text = '';
    req.setEncoding('utf8');
    // A trust chain the admin app posted is the one large body; everything else is small.
    // A chain, or a sealed answer from the query node (up to 8 MiB of leaves, base64), is large; everything else is small.
    const cap = req.url === '/v1/trust-chain' ? 1_100_000 : req.url === '/v1/public-index/open' ? 12_000_000 : 16384;
    req.on('data', (c: string) => { text += c; if (text.length > cap) req.destroy(new Error(`the request is over ${cap} bytes`)); });
    req.on('end', () => { try { resolve(JSON.parse(text || '{}') as Record<string, unknown>); } catch { reject(new BrokerError(400, 'the body is not JSON')); } });
    req.on('error', reject);
  });

  const server = createServer(async (req, res) => {
    try {
      if (req.method === 'GET' && req.url === '/healthz') return reply(res, 200, { ok: true });
      // Support grants (decision 2026-11-30-cells-support-grants): no key in any answer, so nothing here is withheld from the log.
      if (req.method === 'GET' && req.url === '/v1/support-grants') return reply(res, 200, await broker.supportGrants(req.headers.authorization));
      if (req.method === 'POST' && req.url === '/v1/support-use') return reply(res, 200, await broker.supportUse(req.headers.authorization, await readJson(req)));
      if (req.method === 'POST' && req.url === '/v1/trust-chain') return reply(res, 200, await broker.postTrust(req.headers.authorization, await readJson(req)));
      if (req.method === 'GET' && req.url === '/v1/trust-chain') return reply(res, 200, await broker.getTrust(req.headers.authorization));
      if (req.method === 'POST' && req.url === '/v1/trust-chain/read') return reply(res, 200, await broker.readTrust(req.headers.authorization, await readJson(req)));
      if (req.method === 'POST' && req.url === '/v1/device-copy') return reply(res, 200, await broker.deviceCopy(req.headers.authorization, await readJson(req)));
      if (req.method === 'GET' && req.url === '/v1/public-index/mode') return reply(res, 200, await broker.publicIndexMode(req.headers.authorization));
      if (req.method === 'POST' && req.url === '/v1/public-index/seal') return reply(res, 200, await broker.sealLookup(req.headers.authorization, await readJson(req)));
      if (req.method === 'POST' && req.url === '/v1/public-index/open') return reply(res, 200, await broker.openAnswer(req.headers.authorization, await readJson(req)));
      if (req.method !== 'POST' || (req.url !== '/v1/data-key' && req.url !== '/v1/unwrap')) return reply(res, 404, { error: 'not found' });
      const body = await readJson(req);
      const out = req.url === '/v1/data-key' ? await broker.dataKey(req.headers.authorization, body) : await broker.unwrap(req.headers.authorization, body);
      // The caller is logged; the key never is.
      process.stdout.write(`${new Date().toISOString()} ${req.url} for ${out.caller} purpose=${String(body.purpose)}\n`);
      const { caller: _c, ...payload } = out;
      return reply(res, 200, payload);
    } catch (error) {
      const status = error instanceof BrokerError ? error.status : 500;
      const message = error instanceof Error ? error.message : String(error);
      process.stderr.write(`${new Date().toISOString()} ${req.url} refused ${status}: ${message}\n`);
      return reply(res, status, { error: status === 500 ? 'the broker failed' : message });
    }
  });
  if (existsSync(socket)) unlinkSync(socket);
  server.listen(socket, () => {
    // Only the node's root and the pods given the directory reach it; the token check decides who is served.
    chmodSync(socket, 0o660);
    process.stdout.write(`key broker for cell ${config.cellId} listening on ${socket}\n`);
  });
  // The origin's attestation for the company's acceptor, on the node's own address (the broker runs on the host's
  // network) with the origin's certificate from cert-manager, re-read whenever its file changes.
  const attestPort = Number(process.env.ATTEST_PORT ?? '0');
  let attestServer: https.Server | undefined;
  // On a node with no binding (one that is not sealed), there is no company to answer and no settings key to check.
  const bindingFile = process.env.BINDING_FILE ?? '';
  if (attestPort && !existsSync(bindingFile)) process.stdout.write(`no binding at ${bindingFile}: origin attestation is off on this node\n`);
  // Held custody is only for a sealed node, where the host holder is.
  if (custody === 'held' && !existsSync(bindingFile)) throw new Error('held custody needs the binding: it runs only on a sealed node');
  if (attestPort && existsSync(bindingFile)) {
    const dir = need('ORIGIN_TLS_DIR');
    let cached: { mtime: number; ctx: SecureContext } | undefined;
    const context = (): SecureContext | undefined => {
      try {
        const mtime = statSync(`${dir}/tls.crt`).mtimeMs;
        if (cached?.mtime !== mtime) cached = { mtime, ctx: createSecureContext({ cert: readFileSync(`${dir}/tls.crt`), key: readFileSync(`${dir}/tls.key`), minVersion: 'TLSv1.2' }) };
        return cached.ctx;
      } catch {
        return undefined;
      }
    };
    // Until the origin certificate is issued, the throwaway one diolog-node-secrets made each boot, so /certify can be
    // reached: DNS-01 issues the origin certificate through the workload identity /certify lets the cell publish.
    const inputsDir = path.dirname(bindingFile);
    let bootstrap: { ctx: SecureContext; raw: Buffer } | undefined;
    const bootstrapContext = (): { ctx: SecureContext; raw: Buffer } | undefined => {
      try {
        bootstrap ??= { ctx: createSecureContext({ cert: readFileSync(`${inputsDir}/bootstrap-tls.crt`), key: readFileSync(`${inputsDir}/bootstrap-tls.key`), minVersion: 'TLSv1.2' }),
          raw: new X509Certificate(readFileSync(`${inputsDir}/bootstrap-tls.crt`)).raw };
        return bootstrap;
      } catch {
        return undefined;
      }
    };
    const certifier = createCertifier({ cellId: config.cellId, perAddressPerMinute: 20 }, {
      now: () => Date.now(),
      readInputs: () => {
        try {
          const read = (k: string) => ({ publicPem: readFileSync(`${inputsDir}/${k}.public`, 'utf8'), csrPem: readFileSync(`${inputsDir}/${k}.csr`, 'utf8') });
          return { globalClient: read(IDENTITY_KEYS.globalClient), globalWebClient: read(IDENTITY_KEYS.globalWebClient), guardian: read(IDENTITY_KEYS.guardian) } satisfies IdentityInputs;
        } catch {
          return undefined;
        }
      },
      attest: (nonce, userData) => retryTempFail(() => run('nitro-tpm-attest', ['--nonce', '/dev/stdin', '--user-data', '/dev/fd/3'], nonce, userData.toString())),
    });
    const requestKey = requestKeyFromBinding(readFileSync(bindingFile, 'utf8'), config.cellId);
    // The node's own ACME account (C-014), as Let's Encrypt says it is for the key diolog-node-secrets sealed, asked at most
    // every ten minutes; until cert-manager has registered it there is none to name.
    const acmeKeyFile = process.env.ACME_ACCOUNT_KEY_FILE ?? '';
    let acmeCache: { at: number; value: { uri: string; thumbprint: string } | undefined } | undefined;
    const acmeAccount = async () => {
      if (!acmeKeyFile || !existsSync(acmeKeyFile)) return undefined;
      if (acmeCache && Date.now() - acmeCache.at < 10 * 60_000) return acmeCache.value;
      try {
        acmeCache = { at: Date.now(), value: await existingAcmeAccount(readFileSync(acmeKeyFile, 'utf8')) };
      } catch (error) {
        process.stderr.write(`${new Date().toISOString()} the ACME account could not be looked up: ${error instanceof Error ? error.message : String(error)}\n`);
        return undefined;
      }
      return acmeCache.value;
    };
    const attestor = createAttestor({ cellId: config.cellId, perMinute: 6, perAddressPerMinute: 20, requestKey }, {
      now: () => Date.now(),
      acmeAccount,
      attest: (nonce, userData) => retryTempFail(() => run('nitro-tpm-attest', ['--nonce', '/dev/stdin', '--user-data', '/dev/fd/3'], nonce, userData.toString())),
    });
    attestServer = https.createServer({ SNICallback: (_name, cb) => { const ctx = context() ?? bootstrapContext()?.ctx; return ctx ? cb(null, ctx) : cb(new Error('no certificate to serve yet')); } }, async (req, res) => {
      const url = requestTarget(req.url);
      try {
        if (!url) return reply(res, 400, { error: 'the request target does not parse' });
        if (req.method === 'GET' && url.pathname === '/certify') {
          const answer = await certifier.certify(req.socket.remoteAddress ?? 'unknown');
          res.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' });
          return res.end(JSON.stringify(answer));
        }
        if (req.method !== 'GET' || url.pathname !== '/attest') return reply(res, 404, { error: 'not found' });
        const q = url.searchParams;
        const served = (((req.socket as TLSSocket).getCertificate() ?? {}) as { raw?: Buffer }).raw;
        const doc = await attestor.attest({ nonce: q.get('nonce'), t: q.get('t'), sig: q.get('sig') }, servedOrigin(served, bootstrap?.raw), req.socket.remoteAddress ?? 'unknown');
        res.writeHead(200, { 'content-type': 'application/cbor', 'cache-control': 'no-store' });
        res.end(doc);
      } catch (error) {
        const status = error instanceof AttestError ? error.status : 500;
        process.stderr.write(`${new Date().toISOString()} ${url?.pathname ?? 'request'} refused ${status}: ${error instanceof Error ? error.message : String(error)}\n`);
        return reply(res, status, { error: status === 500 ? 'the attestation failed' : (error as Error).message });
      }
    });
    attestServer.headersTimeout = 5000;
    attestServer.requestTimeout = 10000;
    attestServer.listen(attestPort, () => process.stdout.write(`origin attestation for cell ${config.cellId} on port ${attestPort}\n`));
  }
  const stop = () => { attestServer?.close(); server.close(() => process.exit(0)); };
  process.on('SIGTERM', stop);
  process.on('SIGINT', stop);
}

main().catch((error: unknown) => {
  process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
  process.exit(1);
});
