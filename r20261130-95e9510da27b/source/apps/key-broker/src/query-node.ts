/**
 * The global plane's query node (decision docs/decisions/2026-11-30-cells-query-channel.html; plan 3.7): what runs on the
 * release image's query role (an im4gn, diolog-node-role; the fixed query binding, diolog-node-bind), in front of the
 * public index on the same host. At start it makes its HPKE key in memory (query-channel.ts makeQueryKey) and has the
 * NitroTPM attest to it: a document whose public key is that key and whose user data names the key config. It asks for
 * a fresh document every four minutes, so a cell, which refuses one over five minutes old, never sees a stale one and
 * no cell spends one of the TPM's few documents.
 *
 *   GET  /key-config   {config, document}, base64            for the front door to relay to a cell
 *   POST /query        message/ohttp-req -> message/ohttp-res  one sealed look-up, answered sealed (query-gate.ts)
 *   GET  /healthz
 *
 * It listens in plain HTTP on the node's private address: the front door relays bytes it cannot read, and what a cell
 * trusts is the attested key, not the transport. A look-up that does not open under the key gets a 400 and nothing
 * else. The index is reached on this host only, every look-up marked `x-pageindex-retain: none`, and nothing about a
 * look-up is written anywhere: the node logs counts, never paths or bodies.
 */
import http from 'node:http';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { run } from './exec.ts';
import { retryTempFail } from './attest.ts';
import { ChannelRefused, configUserData, makeQueryKey } from './query-channel.ts';
import { createQueryGate } from './query-gate.ts';

export const REFRESH_MS = 4 * 60_000;
const MAX_LOOKUP = 64 * 1024;
const MAX_INDEX_ANSWER = 9 * 1024 * 1024;

export interface QueryNodeDeps {
  /** `nitro-tpm-attest --public-key <spki> --user-data <u>`. */
  attest(spki: Buffer, userData: Buffer): Promise<Buffer>;
  index(l: { method: 'GET' | 'POST'; path: string; body?: Record<string, unknown> }): Promise<{ status: number; body: unknown }>;
  log(e: Record<string, unknown>): void;
}

export async function createQueryNode(deps: QueryNodeDeps) {
  const key = await makeQueryKey();
  const gate = createQueryGate(key, { index: deps.index });
  let document = await deps.attest(key.spki, configUserData(key.config));
  const counts = { answered: 0, refused: 0 };
  const refresh = async () => {
    try {
      document = await deps.attest(key.spki, configUserData(key.config));
    } catch (error) {
      // The last document stands until it is five minutes old; after that cells refuse it, which is the right failure.
      deps.log({ event: 'query.attest_failed', error: error instanceof Error ? error.message.slice(0, 200) : 'unknown' });
    }
  };
  const handle = async (req: http.IncomingMessage, res: http.ServerResponse) => {
    const send = (status: number, type: string, body: string | Buffer) => { res.writeHead(status, { 'content-type': type, 'cache-control': 'no-store' }); res.end(body); };
    try {
      if (req.method === 'GET' && req.url === '/key-config') {
        return send(200, 'application/json', JSON.stringify({ config: key.config.toString('base64'), document: document.toString('base64') }));
      }
      if (req.method === 'GET' && req.url === '/healthz') return send(200, 'application/json', JSON.stringify({ ok: true, ...counts }));
      if (req.method === 'POST' && req.url === '/query') {
        if (req.headers['content-type'] !== 'message/ohttp-req') return send(415, 'application/json', '{"error":"not_a_sealed_lookup"}');
        const chunks: Buffer[] = [];
        let size = 0;
        for await (const c of req) { size += (c as Buffer).length; if (size > MAX_LOOKUP) return send(413, 'application/json', '{"error":"too_large"}'); chunks.push(c as Buffer); }
        try {
          const answer = await gate.answer(Buffer.concat(chunks));
          counts.answered++;
          return send(200, 'message/ohttp-res', answer);
        } catch (error) {
          if (!(error instanceof ChannelRefused) && !(error instanceof SyntaxError)) throw error;
          counts.refused++;
          return send(400, 'application/json', '{"error":"not_a_lookup_for_this_key"}');
        }
      }
      return send(404, 'application/json', '{"error":"not_found"}');
    } catch {
      return send(500, 'application/json', '{"error":"the query node failed"}');
    }
  };
  return { handle, refresh, config: key.config, counts };
}

/** The local index, reached on this host: a look-up marked retain-none, its answer read under a cap. */
export function localIndex(origin: string, token: () => string): QueryNodeDeps['index'] {
  return async (l) => {
    const res = await fetch(`${origin}/${l.path}`, {
      method: l.method, redirect: 'error', signal: AbortSignal.timeout(60_000),
      headers: { authorization: `Bearer ${token()}`, 'x-pageindex-retain': 'none', ...(l.body ? { 'content-type': 'application/json' } : {}) },
      ...(l.body ? { body: JSON.stringify(l.body) } : {}),
    });
    const text = await res.text();
    if (text.length > MAX_INDEX_ANSWER) throw new Error('the index answer is over its cap');
    let body: unknown = null;
    try { body = text ? JSON.parse(text) : null; } catch { body = null; }
    return { status: res.status, body };
  };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const need = (n: string) => { const v = process.env[n]?.trim(); if (!v) throw new Error(`${n} is required`); return v; };
  const origin = need('QUERY_INDEX_URL');
  if (!/^http:\/\/127\.0\.0\.1:\d{2,5}$/.test(origin)) throw new Error('QUERY_INDEX_URL is the index on this host: http://127.0.0.1:<port>');
  const tokenFile = need('QUERY_INDEX_TOKEN_FILE');
  const log = (e: Record<string, unknown>) => process.stdout.write(`${JSON.stringify(e)}\n`);
  const node = await createQueryNode({
    attest: (spki, userData) => retryTempFail(() => run('nitro-tpm-attest', ['--public-key', '/dev/stdin', '--user-data', '/dev/fd/3'], spki, userData)),
    index: localIndex(origin, () => readFileSync(tokenFile, 'utf8').trim()),
    log,
  });
  setInterval(() => void node.refresh(), REFRESH_MS).unref();
  setInterval(() => log({ event: 'query.counts', ...node.counts }), 60_000).unref();
  const port = Number(process.env.QUERY_PORT ?? 8446);
  http.createServer((req, res) => void node.handle(req, res)).listen(port, () => log({ event: 'query.listening', port }));
}
