/**
 * The query node's gate (decision docs/decisions/2026-11-30-cells-query-channel.html; plan 3.7): on the release image's
 * query role, in front of the public index on the same host. It holds an HPKE key made in memory at start, attests to
 * its key config, and serves:
 *
 *   GET  /key-config   {config, document}                 the key config and a NitroTPM document over it, refreshed
 *   POST /query        message/ohttp-req -> message/ohttp-res  one sealed look-up, answered sealed
 *
 * It opens each look-up in memory and checks it as the front door did when look-ups travelled in clear
 * (apps/front-door/src/public-index.ts): a search of one public container with only a public search's fields, or a
 * public document's leaves. A rule by id is answered inside the cell, so it is refused here. The look-up goes to the
 * local index marked `x-pageindex-retain: none`, and a leaves answer passes only when the index names a public
 * container. Errors are sealed too, under an outer 200, so the relay learns nothing from them.
 */
import { PUBLIC_CONTAINER_SOURCE } from './query-rules.ts';
import { ChannelRefused, openLookup, type Answer, type Lookup } from './query-channel.ts';

export const PUBLIC_CONTAINER = new RegExp(PUBLIC_CONTAINER_SOURCE);
const SEARCH = /^v3\/documents\/search$/;
const LEAVES = /^v3\/documents\/[0-9a-f]{24}\/leaves(?:\/[A-Za-z0-9._-]{1,64})?$/;
const SEARCH_FIELDS = new Set(['q', 'containerTag', 'filter', 'topK', 'includeText', 'maxCandidates', 'includeRepresentativeLeaves', 'representativeLeafCount',
  'representativeLeafBudgetTokens', 'neighbourLeaves']);
const MAX_ANSWER = 8 * 1024 * 1024;

/** The checks a look-up passes before it reaches the index; throws on anything else. */
export function checkLookup(l: Lookup): { method: 'GET' | 'POST'; path: string; body?: Record<string, unknown> } {
  if (l.method === 'POST' && SEARCH.test(l.path)) {
    const b = l.body as Record<string, unknown> | undefined;
    if (!b || typeof b !== 'object' || Array.isArray(b)) throw new ChannelRefused('a search carries a body');
    for (const k of Object.keys(b)) if (!SEARCH_FIELDS.has(k)) throw new ChannelRefused(`a public search does not carry ${k}`);
    if (typeof b.containerTag !== 'string' || !PUBLIC_CONTAINER.test(b.containerTag)) throw new ChannelRefused('a search names one public container');
    if (typeof b.q !== 'string' || !b.q || b.q.length > 4000) throw new ChannelRefused('a search carries its words, at most 4,000 characters');
    return { method: 'POST', path: l.path, body: b };
  }
  if (l.method === 'GET' && LEAVES.test(l.path.split('?')[0]!)) {
    const [path, query = ''] = l.path.split('?');
    for (const [k, v] of new URLSearchParams(query)) {
      if (!((k === 'underNodeId' && /^[A-Za-z0-9._-]{1,64}$/.test(v)) || (k === 'limit' && /^[1-9][0-9]{0,2}$/.test(v)))) throw new ChannelRefused(`a leaves look-up does not carry ${k}`);
    }
    return { method: 'GET', path: query ? `${path}?${query}` : path! };
  }
  throw new ChannelRefused('the query node answers a public search or a public document\'s leaves; a rule by id is answered in the cell');
}

export function createQueryGate(key: { keyPair: CryptoKeyPair; keyId: number }, deps: {
  /** The local index: the look-up, marked retain-none, and its answer, read under a cap. */
  index(l: { method: 'GET' | 'POST'; path: string; body?: Record<string, unknown> }): Promise<{ status: number; body: unknown }>;
}) {
  return {
    /** One sealed look-up answered sealed; a look-up that does not open throws, and nothing is answered. */
    async answer(sealed: Buffer): Promise<Buffer> {
      const { lookup, seal } = await openLookup(key.keyPair, key.keyId, sealed);
      let answer: Answer;
      try {
        const l = checkLookup(lookup);
        const got = await deps.index(l);
        // Only a 200's body passes, as the front door did: anything else is a fixed answer, never the index's own words.
        if (got.status !== 200) {
          answer = got.status === 404 ? { status: 404, body: { error: 'not_found' } } : { status: 502, body: { error: 'public_index_unavailable', status: got.status } };
        } else {
          if (l.method === 'GET') {
            const container = (got.body as { containerTag?: unknown } | null)?.containerTag;
            if (typeof container !== 'string' || !PUBLIC_CONTAINER.test(container)) throw new ChannelRefused('the index did not name a public container for this document');
          }
          if (JSON.stringify(got.body ?? null).length > MAX_ANSWER) throw new ChannelRefused('the answer is over 8 MiB');
          answer = { status: 200, body: got.body };
        }
      } catch (error) {
        answer = { status: error instanceof ChannelRefused ? 403 : 502, body: { error: error instanceof ChannelRefused ? error.message : 'the index did not answer' } };
      }
      return seal(answer);
    },
  };
}
