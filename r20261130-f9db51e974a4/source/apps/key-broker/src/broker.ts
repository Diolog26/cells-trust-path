/**
 * The cell's key broker (architecture section 9.2): the one process on a cell node that may use the company's content
 * key. The key's policy lets the node's role decrypt and generate data keys only with a NitroTPM attestation document
 * whose PCRs match a release the company accepted, and KMS then returns the key encrypted to a public key inside that
 * document, so it is readable only by whoever holds the matching private key: this process, which made it in memory
 * when it started and never writes it down.
 *
 * It answers two requests from the cell's own workloads, over a socket on the node:
 * - a new data key for a purpose: the plaintext, and the copy wrapped under the content key for the caller to store;
 * - a wrapped data key unwrapped again.
 * Each is scoped by an encryption context naming the cell and the purpose, so a key wrapped for one purpose or one
 * cell cannot be unwrapped as another. A caller proves who it is with a projected service-account token for the
 * broker's audience, which the broker checks with the cluster (TokenReview) against the accounts it was told to
 * serve. Each account is served only the purposes it was given, so a workload that may unwrap the API's keyring
 * cannot ask for the database's key, and each caller may make at most a few requests a minute, so a loop cannot
 * run up KMS calls.
 *
 * The method is the one proved on Graviton on 28 November 2026 (docs/architecture/research/2026-11-28-nitrotpm-spike.md):
 * an RSA key, `nitro-tpm-attest --public-key`, KMS with the document as the Recipient, and the CMS envelope KMS returns
 * opened with that private key.
 */

import { isHeldWrapped, type HeldKeys } from './held.ts';
import crypto from 'node:crypto';
import { ChannelRefused, sealLookup, verifyQueryConfig, type Answer, type Lookup } from './query-channel.ts';

export interface BrokerDeps {
  /** `nitro-tpm-attest --public-key <der>`: a fresh, signed attestation document carrying the public key. */
  attest(publicKeyDer: Buffer): Promise<Buffer>;
  /** KMS GenerateDataKey and Decrypt with the attestation as the Recipient; each returns CiphertextForRecipient. */
  kms: {
    generateDataKey(input: { keyId: string; context: Record<string, string>; attestation: Buffer }): Promise<{ ciphertextBlob: Buffer; forRecipient: Buffer }>;
    decrypt(input: { keyId: string; ciphertextBlob: Buffer; context: Record<string, string>; attestation: Buffer }): Promise<{ forRecipient: Buffer }>;
  };
  /** Opens KMS's CMS envelope with the broker's private key. */
  openEnvelope(cms: Buffer): Promise<Buffer>;
  /** The cluster's verdict on a token: the service account it belongs to, if authenticated for the audience. */
  review(token: string, audience: string): Promise<{ serviceAccount: string } | null>;
  now(): number;
  /**
   * Under held custody, the holder of the company's master key (docs/plans/cells-master-key.md 1.3, 1.3a): on a sealed
   * node, the host's diolog-holder over its root-only socket (holder-socket.ts), so this process never holds the key.
   */
  held?: HeldKeys;
  /** Why no key may be served right now (the model-logging guard, plan 3.4), or null. */
  refusal?: () => string | null;
  /**
   * The holder's support routes (decision 2026-11-30-cells-support-grants), relayed for a caller given the `support`
   * purpose (the grants, and each use) or `trust-chain` (a chain the admin app posted to the cell).
   */
  /**
   * The sealed channel to the query node (decision 2026-11-30-cells-query-channel), for a caller given `public-index`:
   * the query binding's PCR15 the release pins, and which releases the query node may run.
   */
  query?: { queryPcr15(): string | null; acceptRelease(pcr4: string, pcr12: string): boolean; rootFingerprint256?: string };
  support?: {
    grants(): Promise<{ status: number; body: Record<string, unknown> }>;
    use(line: Record<string, unknown>): Promise<{ status: number; body: Record<string, unknown> }>;
    post(chain: string): Promise<{ status: number; body: Record<string, unknown> }>;
    chain(): Promise<{ status: number; body: Record<string, unknown> }>;
    deviceCopy(device: string): Promise<{ status: number; body: Record<string, unknown> }>;
    readChain(request: Record<string, unknown>): Promise<{ status: number; body: Record<string, unknown> }>;
  };
}

export interface BrokerConfig {
  cellId: string;
  /** KMS custody: the company's content key. Absent under held custody. */
  keyArn?: string;
  /** `kms` (the default) or `held`: the master key in this process's memory, with no KMS key (plan 1.4). */
  custody?: 'kms' | 'held';
  audience: string;
  /** Each service account the broker serves (`namespace:name`), and the purposes it may ask for. */
  allowed: Record<string, string[]>;
  /** Requests per caller per minute. */
  perMinute: number;
  /** Support requests per caller per minute: one per request a staff guest makes, so far more than keys. */
  supportPerMinute?: number;
}

export class BrokerError extends Error {
  constructor(readonly status: number, message: string) {
    super(message);
    this.name = 'BrokerError';
  }
}

const PURPOSE = /^[a-z0-9][a-z0-9-]{0,39}$/;
const KEY_ARN = /^arn:aws:kms:[a-z0-9-]+:\d{12}:key\/[0-9a-f-]{36}$/;

export function createBroker(config: BrokerConfig, deps: BrokerDeps & { publicKeyDer: Buffer }) {
  if (!/^[a-z0-9]([a-z0-9-]{0,38}[a-z0-9])?$/.test(config.cellId)) throw new Error(`${config.cellId} is not a cell id`);
  const held = config.custody === 'held';
  if (config.custody !== undefined && config.custody !== 'kms' && !held) throw new Error('custody is kms or held');
  if (held) {
    if (config.keyArn !== undefined) throw new Error('held custody uses no KMS key');
    if (!deps.held) throw new Error('held custody needs the holder of the master key');
  } else if (!KEY_ARN.test(config.keyArn ?? '')) throw new Error('the content key is a KMS key ARN');
  const accounts = Object.entries(config.allowed);
  if (!accounts.length || !accounts.every(([a, ps]) => /^[a-z0-9-]+:[a-z0-9-]+$/.test(a) && ps.length > 0 && ps.every((p) => PURPOSE.test(p)))) {
    throw new Error('the broker serves at least one namespace:name service account, each with at least one purpose');
  }
  const recent = new Map<string, number[]>();

  function serving(): void {
    const why = deps.refusal?.();
    if (why) throw new BrokerError(503, `the broker is serving no keys: ${why}`);
  }

  const supportRecent = new Map<string, number[]>();
  /** A caller given `purpose`, held to the support window rather than the keys' one. */
  async function supportCaller(authorization: string | undefined, purpose: 'support' | 'trust-chain' | 'public-index'): Promise<string> {
    if (purpose !== 'public-index' && !deps.support) throw new BrokerError(404, 'this cell has no company trust chain');
    const token = /^Bearer ([A-Za-z0-9._-]+)$/.exec(authorization ?? '')?.[1];
    if (!token) throw new BrokerError(401, 'a service-account token for the broker is required');
    const who = await deps.review(token, config.audience);
    if (!who) throw new BrokerError(401, 'the token is not valid for the broker');
    if (!config.allowed[who.serviceAccount]?.includes(purpose)) throw new BrokerError(403, `${who.serviceAccount} may not use ${purpose}`);
    const t = deps.now();
    const limit = config.supportPerMinute ?? 1200;
    const window = (supportRecent.get(who.serviceAccount) ?? []).filter((x) => t - x < 60_000);
    if (window.length >= limit) throw new BrokerError(429, `${who.serviceAccount} has made ${limit} support requests this minute`);
    window.push(t);
    supportRecent.set(who.serviceAccount, window);
    return who.serviceAccount;
  }
  const relay = (r: { status: number; body: Record<string, unknown> }) => {
    if (r.status !== 200) throw new BrokerError(r.status === 0 ? 502 : r.status, String(r.body.error ?? 'the holder refused'));
    return r.body;
  };

  async function caller(authorization: string | undefined): Promise<string> {
    const token = /^Bearer ([A-Za-z0-9._-]+)$/.exec(authorization ?? '')?.[1];
    if (!token) throw new BrokerError(401, 'a service-account token for the broker is required');
    const who = await deps.review(token, config.audience);
    if (!who) throw new BrokerError(401, 'the token is not valid for the broker');
    if (!Object.hasOwn(config.allowed, who.serviceAccount)) throw new BrokerError(403, `${who.serviceAccount} is not served by the broker`);
    const t = deps.now();
    const window = (recent.get(who.serviceAccount) ?? []).filter((x) => t - x < 60_000);
    if (window.length >= config.perMinute) throw new BrokerError(429, `${who.serviceAccount} has made ${config.perMinute} requests this minute`);
    window.push(t);
    recent.set(who.serviceAccount, window);
    return who.serviceAccount;
  }

  function context(caller: string, purpose: unknown): Record<string, string> {
    if (typeof purpose !== 'string' || !PURPOSE.test(purpose)) throw new BrokerError(400, 'purpose is 1-40 of [a-z0-9-]');
    if (!config.allowed[caller]!.includes(purpose)) throw new BrokerError(403, `${caller} may not ask for ${purpose} keys`);
    return { 'diolog:cell': config.cellId, 'diolog:purpose': purpose };
  }

  async function open(forRecipient: Buffer): Promise<Buffer> {
    const key = await deps.openEnvelope(forRecipient);
    if (key.length !== 32) throw new BrokerError(502, `KMS returned a ${key.length}-byte key, not 32`);
    return key;
  }

  const notYet = () => new BrokerError(503, "this node has not been handed the company's master key yet");

  // Look-ups sealed and waiting for their answers: each opens once, within two minutes.
  const pendingLookups = new Map<string, { open: (r: Buffer) => Answer; at: number }>();

  return {
    /**
     * How this cell's public look-ups leave it: sealed where the company holds its own key, in clear elsewhere. Any
     * account the broker serves may ask; the API asks before its first look-up.
     */
    async publicIndexMode(authorization: string | undefined) {
      const token = /^Bearer ([A-Za-z0-9._-]+)$/.exec(authorization ?? '')?.[1];
      if (!token) throw new BrokerError(401, 'a service-account token for the broker is required');
      const who = await deps.review(token, config.audience);
      if (!who || !Object.hasOwn(config.allowed, who.serviceAccount)) throw new BrokerError(403, 'not an account the broker serves');
      return { sealed: held };
    },
    /**
     * A public look-up sealed to the attested query node: the broker checks the query node's key config and document,
     * seals the look-up, and keeps the context to open the answer. The API carries the sealed bytes over the front door.
     */
    async sealLookup(authorization: string | undefined, body: { config?: unknown; document?: unknown; lookup?: unknown }) {
      await supportCaller(authorization, 'public-index');
      if (!deps.query) throw new BrokerError(404, 'this cell has no sealed public index');
      const pcr15 = deps.query.queryPcr15();
      if (!pcr15) throw new BrokerError(503, 'this release pins no query binding, so no look-up is sealed');
      if (typeof body.config !== 'string' || typeof body.document !== 'string') throw new BrokerError(400, 'config and document are base64');
      const config = Buffer.from(body.config, 'base64'), document = Buffer.from(body.document, 'base64');
      // Checked on every look-up (milliseconds), so a config past its five minutes is refused and fetched again.
      try {
        verifyQueryConfig(config, document, { now: deps.now(), queryPcr15: pcr15, acceptRelease: deps.query.acceptRelease,
          ...(deps.query.rootFingerprint256 ? { rootFingerprint256: deps.query.rootFingerprint256 } : {}) });
      } catch (error) {
        throw new BrokerError(502, `the query node's key config was refused: ${error instanceof Error ? error.message : String(error)}`);
      }
      const l = body.lookup as Lookup;
      if (!l || (l.method !== 'GET' && l.method !== 'POST') || typeof l.path !== 'string' || l.path.length > 512) throw new BrokerError(400, 'a look-up is a method, a path and a body');
      const { sealed, open } = await sealLookup(config, { method: l.method, path: l.path, ...(l.body !== undefined ? { body: l.body } : {}) });
      for (const [h, p] of pendingLookups) if (deps.now() - p.at > 120_000) pendingLookups.delete(h);
      if (pendingLookups.size >= 512) throw new BrokerError(429, 'too many look-ups are waiting for answers');
      const handle = crypto.randomBytes(16).toString('hex');
      pendingLookups.set(handle, { open, at: deps.now() });
      return { handle, sealed: sealed.toString('base64') };
    },
    /** The query node's sealed answer opened under the look-up it answers, once. */
    async openAnswer(authorization: string | undefined, body: { handle?: unknown; answer?: unknown }) {
      await supportCaller(authorization, 'public-index');
      if (typeof body.handle !== 'string' || typeof body.answer !== 'string') throw new BrokerError(400, 'handle and answer');
      const p = pendingLookups.get(body.handle);
      pendingLookups.delete(body.handle);
      if (!p || deps.now() - p.at > 120_000) throw new BrokerError(404, 'no look-up is waiting under this handle');
      try {
        return p.open(Buffer.from(body.answer, 'base64'));
      } catch (error) {
        if (error instanceof ChannelRefused) throw new BrokerError(502, error.message);
        throw error;
      }
    },
    /** The live support grants and every identity a grant has named, for the API's per-request check. */
    async supportGrants(authorization: string | undefined) {
      await supportCaller(authorization, 'support');
      return relay(await deps.support!.grants());
    },
    /** One use by a staff guest, recorded by the holder (which checks it against the grant) before the API answers. */
    async supportUse(authorization: string | undefined, body: Record<string, unknown>) {
      await supportCaller(authorization, 'support');
      const { grant, issuer, subject, account, surface, write, operation } = body;
      return relay(await deps.support!.use({ grant, issuer, subject, account, surface, write, ...(operation !== undefined ? { operation } : {}) }));
    },
    /** A recovery copy for a phone a statement added, past its wait: only that phone can open it. */
    async deviceCopy(authorization: string | undefined, body: { device?: unknown }) {
      await supportCaller(authorization, 'trust-chain');
      if (typeof body.device !== 'string') throw new BrokerError(400, 'device is <admin>/<device>');
      return relay(await deps.support!.deviceCopy(body.device));
    },
    /** The chain file the holder reads, for the admin app, which verifies it from the binding it pinned. */
    async getTrust(authorization: string | undefined) {
      await supportCaller(authorization, 'trust-chain');
      return relay(await deps.support!.chain());
    },
    /** The chain for a roster device's own signed read (decision 2026-11-30-cells-chain-read); the holder checks it. */
    async readTrust(authorization: string | undefined, body: Record<string, unknown>) {
      await supportCaller(authorization, 'trust-chain');
      const { device, time, nonce, signature } = body;
      return relay(await deps.support!.readChain({ device, time, nonce, signature }));
    },
    /** A trust chain the admin app posted to the cell's own address, for the holder to verify and take. */
    async postTrust(authorization: string | undefined, body: { chain?: unknown }) {
      await supportCaller(authorization, 'trust-chain');
      if (typeof body.chain !== 'string' || !body.chain || body.chain.length > 1_048_576) throw new BrokerError(400, 'chain is the trust chain file, at most 1 MiB');
      return relay(await deps.support!.post(body.chain));
    },
    /** A new 256-bit data key for a purpose: the plaintext for the caller to use, and the wrapped copy to store. */
    async dataKey(authorization: string | undefined, body: { purpose?: unknown }) {
      serving();
      const who = await caller(authorization);
      const ctx = context(who, body.purpose);
      if (held) {
        const out = await deps.held!.dataKey({ cell: config.cellId, purpose: ctx['diolog:purpose']! });
        if (!out) throw notYet();
        return { caller: who, plaintext: out.key.toString('base64'), ciphertextBlob: out.blob.toString('base64') };
      }
      const out = await deps.kms.generateDataKey({ keyId: config.keyArn!, context: ctx, attestation: await deps.attest(deps.publicKeyDer) });
      return { caller: who, plaintext: (await open(out.forRecipient)).toString('base64'), ciphertextBlob: out.ciphertextBlob.toString('base64') };
    },
    /** A stored data key unwrapped again, under the same purpose it was made for. */
    async unwrap(authorization: string | undefined, body: { purpose?: unknown; ciphertextBlob?: unknown }) {
      serving();
      const who = await caller(authorization);
      const ctx = context(who, body.purpose);
      if (typeof body.ciphertextBlob !== 'string' || !/^[A-Za-z0-9+/]+={0,2}$/.test(body.ciphertextBlob) || body.ciphertextBlob.length > 8192) {
        throw new BrokerError(400, 'ciphertextBlob is a base64 KMS ciphertext');
      }
      if (held) {
        const blob = Buffer.from(body.ciphertextBlob, 'base64');
        if (!isHeldWrapped(blob)) throw new BrokerError(400, 'under held custody a stored key is one wrapped under the master key');
        let key: Buffer | null;
        try {
          key = await deps.held!.unwrap({ cell: config.cellId, purpose: ctx['diolog:purpose']! }, blob);
        } catch (e) {
          if (e instanceof BrokerError) throw e;
          throw new BrokerError(403, 'the key was not wrapped for this cell and purpose');
        }
        if (!key) throw notYet();
        return { caller: who, plaintext: key.toString('base64') };
      }
      const out = await deps.kms.decrypt({ keyId: config.keyArn!, ciphertextBlob: Buffer.from(body.ciphertextBlob, 'base64'), context: ctx, attestation: await deps.attest(deps.publicKeyDer) });
      return { caller: who, plaintext: (await open(out.forRecipient)).toString('base64') };
    },
  };
}
