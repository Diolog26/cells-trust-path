/**
 * Data keys under a master key the broker holds in memory, for a company that holds its own key without an AWS account
 * (docs/plans/cells-master-key.md 1.4; decision docs/decisions/2026-11-29-cells-master-key-no-account.html).
 *
 * The broker still makes a random 256-bit data key per request, as it does through KMS. It wraps that key with
 * AES-256-GCM under one wrapping key derived by HKDF-SHA256 from the master key, and binds the cell and the purpose as
 * associated data, so a key wrapped for one purpose or one cell does not open as another. Data keys are never derived
 * from the master key directly: that would repeat a key for the same inputs, and could not reproduce the random keys
 * already stored under KMS.
 *
 * A wrapped key is `DHK1 || iv (12) || ciphertext (32) || tag (16)`, 64 bytes. The magic marks it as wrapped here, so
 * it can never be mistaken for a KMS ciphertext, whose first byte is 0x01.
 */
import crypto from 'node:crypto';

export const HELD_MAGIC = Buffer.from('DHK1', 'ascii');
const IV = 12;
const KEY = 32;
const TAG = 16;
export const HELD_WRAPPED_LENGTH = HELD_MAGIC.length + IV + KEY + TAG;
const WRAPPING_INFO = 'diolog/cell-data-key-wrapping/v1';

export interface KeyScope {
  cell: string;
  purpose: string;
}

/** The one key the master key is used for directly. */
function wrappingKey(master: Buffer): Buffer {
  if (master.length !== KEY) throw new Error(`the master key is ${master.length} bytes, not ${KEY}`);
  return Buffer.from(crypto.hkdfSync('sha256', master, Buffer.alloc(0), WRAPPING_INFO, KEY));
}

/** The associated data: the cell and the purpose, in one unambiguous form. */
function aad(scope: KeyScope): Buffer {
  return Buffer.from(JSON.stringify(['diolog-cell-data-key', scope.cell, scope.purpose]), 'utf8');
}

export function isHeldWrapped(blob: Buffer): boolean {
  return blob.length === HELD_WRAPPED_LENGTH && blob.subarray(0, HELD_MAGIC.length).equals(HELD_MAGIC);
}

/** A data key wrapped under the master key, for that scope alone. */
export function wrapDataKey(master: Buffer, scope: KeyScope, dataKey: Buffer): Buffer {
  if (dataKey.length !== KEY) throw new Error(`a data key is ${KEY} bytes`);
  const iv = crypto.randomBytes(IV);
  const cipher = crypto.createCipheriv('aes-256-gcm', wrappingKey(master), iv, { authTagLength: TAG });
  cipher.setAAD(aad(scope));
  const ciphertext = Buffer.concat([cipher.update(dataKey), cipher.final()]);
  return Buffer.concat([HELD_MAGIC, iv, ciphertext, cipher.getAuthTag()]);
}

/** The data key again; throws when the blob was wrapped for another scope, under another master key, or altered. */
export function unwrapDataKey(master: Buffer, scope: KeyScope, blob: Buffer): Buffer {
  if (!isHeldWrapped(blob)) throw new Error('the blob is not a data key wrapped under the held master key');
  const iv = blob.subarray(HELD_MAGIC.length, HELD_MAGIC.length + IV);
  const ciphertext = blob.subarray(HELD_MAGIC.length + IV, HELD_MAGIC.length + IV + KEY);
  const tag = blob.subarray(HELD_MAGIC.length + IV + KEY);
  const decipher = crypto.createDecipheriv('aes-256-gcm', wrappingKey(master), iv, { authTagLength: TAG });
  decipher.setAAD(aad(scope));
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}

/** What a held-custody broker asks of the holder: a new wrapped data key, or a stored one opened, for one scope. */
export interface HeldKeys {
  /** Null until the holder has been handed the master key. */
  dataKey(scope: KeyScope): Promise<{ key: Buffer; blob: Buffer } | null>;
  /** Null until the holder has the key; throws when the blob was not wrapped for this scope under it. */
  unwrap(scope: KeyScope, blob: Buffer): Promise<Buffer | null>;
}

/** The holder in this process: the master key as it was handed over, or null. */
export function localHeldKeys(masterKey: () => Buffer | null): HeldKeys {
  return {
    async dataKey(scope) {
      const m = masterKey();
      if (!m) return null;
      const key = crypto.randomBytes(KEY);
      return { key, blob: wrapDataKey(m, scope, key) };
    },
    async unwrap(scope, blob) {
      const m = masterKey();
      return m ? unwrapDataKey(m, scope, blob) : null;
    },
  };
}
