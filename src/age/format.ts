// The age file format (c2sp.org/age, v1) with the one recipient type Cairn allows: mlkem768x25519.
// Header: strict ABNF parsing. Payload: STREAM, 64 KiB chunks of ChaCha20-Poly1305.
import { createCipheriv, createDecipheriv, createHmac, hkdfSync, randomBytes, timingSafeEqual } from 'node:crypto';
import { CairnError } from '../errors.js';
import { openBase, sealBase } from './hpke.js';
import { parseIdentity, parseRecipient } from './keys.js';
import { XWING } from './xwing.js';

const VERSION_LINE = 'age-encryption.org/v1';
const STANZA_TYPE = 'mlkem768x25519';
const INFO = Buffer.from('age-encryption.org/mlkem768x25519');
const CHUNK = 64 * 1024;
const TAG = 16;
const NONE = Buffer.alloc(0);
const B64 = /^[A-Za-z0-9+/]*$/;
const VCHARS = /^[\x21-\x7e]+$/;

export interface Stanza {
  args: string[];
  body: Buffer;
}

/** Codes: age-header (malformed), age-no-match (no stanza opens), age-hmac (header altered), age-payload (stream altered or cut). */
export class AgeError extends CairnError {
  /** For age-payload: the plaintext that authenticated before the failure. Hidden, so logging the error cannot print it. */
  declare readonly partial: Buffer;
  constructor(code: 'age-header' | 'age-no-match' | 'age-hmac' | 'age-payload', message: string, partial: Buffer = NONE) {
    super(code, message);
    Object.defineProperty(this, 'partial', { value: partial, enumerable: false });
  }
}

const b64 = (b: Uint8Array): string => Buffer.from(b).toString('base64').replace(/=+$/, '');

/** Unpadded base64 that is the canonical encoding of its bytes (no stray trailing bits); null otherwise. */
function b64Canonical(s: string): Buffer | null {
  if (!B64.test(s) || s.length % 4 === 1) return null;
  const bytes = Buffer.from(s, 'base64');
  return b64(bytes) === s ? bytes : null;
}

const hkdf = (ikm: Uint8Array, salt: Uint8Array, info: string): Buffer => Buffer.from(hkdfSync('sha256', ikm, salt, info, 32));

export interface ParsedHeader {
  stanzas: Stanza[];
  mac: Buffer;
  /** The bytes the MAC covers: the whole header up to and including "---". */
  macInput: Buffer;
  payloadStart: number;
}

export function parseHeader(file: Uint8Array): ParsedHeader {
  const buf = Buffer.from(file.buffer, file.byteOffset, file.byteLength);
  const fail = (why: string): never => {
    throw new AgeError('age-header', `The file header is not valid (${why}).`);
  };
  let pos = 0;
  const line = (): string => {
    const nl = buf.indexOf(0x0a, pos);
    if (nl === -1) return fail('it ends early');
    const s = buf.subarray(pos, nl).toString('latin1');
    pos = nl + 1;
    return s;
  };
  if (line() !== VERSION_LINE) fail('not an age v1 file');
  const stanzas: Stanza[] = [];
  for (;;) {
    const start = pos;
    const l = line();
    if (l.startsWith('-> ')) {
      const args = l.slice(3).split(' ');
      if (!args.every((a) => VCHARS.test(a))) fail('a stanza argument is malformed');
      const lines: string[] = [];
      for (;;) {
        const b = line();
        if (!B64.test(b) || b.length > 64) fail('a stanza body is malformed');
        lines.push(b);
        if (b.length < 64) break;
      }
      const body = b64Canonical(lines.join(''));
      if (!body) fail('a stanza body is not canonical base64');
      stanzas.push({ args, body: body as Buffer });
    } else if (l.startsWith('--- ')) {
      if (stanzas.length === 0) fail('there are no recipients');
      const text = l.slice(4);
      const mac = text.length === 43 ? b64Canonical(text) : null;
      if (!mac || mac.length !== 32) fail('the MAC line is malformed');
      return { stanzas, mac: mac as Buffer, macInput: buf.subarray(0, start + 3), payloadStart: pos };
    } else {
      return fail('unexpected line');
    }
  }
}

/** Write a header: the stanzas, then the MAC under the file key. Exact inverse of parseHeader for a canonical header. */
export function serializeHeader(stanzas: Stanza[], fileKey: Uint8Array): Buffer {
  let h = `${VERSION_LINE}\n`;
  for (const s of stanzas) {
    h += `-> ${s.args.join(' ')}\n`;
    const body = b64(s.body);
    for (let i = 0; i < body.length; i += 64) h += `${body.slice(i, i + 64)}\n`;
    if (body.length % 64 === 0) h += '\n'; // the body must end with a line shorter than 64 characters, which may be empty
  }
  h += '---';
  const mac = createHmac('sha256', hkdf(fileKey, NONE, 'header')).update(h, 'latin1').digest();
  return Buffer.from(`${h} ${b64(mac)}\n`, 'latin1');
}

const chunkNonce = (index: number, last: boolean): Buffer => {
  const n = Buffer.alloc(12);
  n.writeBigUInt64BE(BigInt(index), 3);
  n[11] = last ? 1 : 0;
  return n;
};

export function aeadOpen(key: Buffer, nonce: Buffer, data: Buffer): Buffer {
  const d = createDecipheriv('chacha20-poly1305', key, nonce, { authTagLength: TAG });
  d.setAuthTag(data.subarray(data.length - TAG));
  return Buffer.concat([d.update(data.subarray(0, data.length - TAG)), d.final()]);
}

export function aeadSeal(key: Buffer, nonce: Buffer, data: Uint8Array): Buffer {
  const c = createCipheriv('chacha20-poly1305', key, nonce, { authTagLength: TAG });
  return Buffer.concat([c.update(data), c.final(), c.getAuthTag()]);
}

/** The payload: a 16-byte nonce, then the STREAM chunks. Exposed so a known file key and nonce can reproduce a known file. */
export function encryptPayload(fileKey: Uint8Array, nonce: Uint8Array, plaintext: Uint8Array): Buffer {
  const key = hkdf(fileKey, nonce, 'payload');
  const parts: Buffer[] = [Buffer.from(nonce)];
  const count = Math.max(1, Math.ceil(plaintext.length / CHUNK));
  for (let i = 0; i < count; i++) {
    parts.push(aeadSeal(key, chunkNonce(i, i === count - 1), plaintext.subarray(i * CHUNK, (i + 1) * CHUNK)));
  }
  return Buffer.concat(parts);
}

export function decryptPayload(fileKey: Uint8Array, payload: Buffer): Buffer {
  const fail = (why: string, partial: Buffer): never => {
    throw new AgeError('age-payload', `The file's contents are damaged or cut short (${why}).`, partial);
  };
  // age counts the 16-byte nonce as part of the header, so a file cut off before it is a header failure.
  if (payload.length < 16) throw new AgeError('age-header', 'The file ends before its contents.');
  const key = hkdf(fileKey, payload.subarray(0, 16), 'payload');
  const data = payload.subarray(16);
  if (data.length === 0) return fail('it has no data', NONE);
  const out: Buffer[] = [];
  for (let off = 0, i = 0; off < data.length; i++) {
    const len = Math.min(data.length - off, CHUNK + TAG);
    const last = off + len === data.length;
    const so_far = (): Buffer => Buffer.concat(out);
    if (len < TAG) return fail('a block is too short', so_far());
    let plain: Buffer;
    try {
      plain = aeadOpen(key, chunkNonce(i, last), data.subarray(off, off + len));
    } catch {
      return fail('a block does not authenticate', so_far());
    }
    if (last && plain.length === 0 && i > 0) return fail('the last block is empty', so_far());
    out.push(plain);
    off += len;
  }
  return Buffer.concat(out);
}

/** Encrypt to one or more post-quantum recipients ('age1pq1…'). */
export function encrypt(plaintext: Uint8Array, recipients: string[]): Buffer {
  if (recipients.length === 0) throw new CairnError('no-recipients', 'There is nobody to encrypt to.');
  const fileKey = randomBytes(16);
  const stanzas: Stanza[] = recipients.map((r) => {
    const { enc, ct } = sealBase(parseRecipient(r), INFO, NONE, fileKey);
    return { args: [STANZA_TYPE, b64(enc)], body: ct };
  });
  return Buffer.concat([serializeHeader(stanzas, fileKey), encryptPayload(fileKey, randomBytes(16), plaintext)]);
}

/** age requires a passphrase stanza to be the only stanza in its file. */
export function checkScryptAlone(stanzas: Stanza[]): void {
  if (stanzas.length > 1 && stanzas.some((s) => s.args[0] === 'scrypt')) {
    throw new AgeError('age-header', 'A passphrase stanza must be the only recipient.');
  }
}

/** Check the header MAC under a recovered file key, then decrypt the payload. */
export function openWithFileKey(file: Uint8Array, header: ParsedHeader, fileKey: Uint8Array): Buffer {
  const expected = createHmac('sha256', hkdf(fileKey, NONE, 'header')).update(header.macInput).digest();
  if (!timingSafeEqual(expected, header.mac)) throw new AgeError('age-hmac', 'The file header has been altered.');
  return decryptPayload(fileKey, Buffer.from(file.buffer, file.byteOffset + header.payloadStart, file.byteLength - header.payloadStart));
}

/** Decrypt with one or more post-quantum identities ('AGE-SECRET-KEY-PQ-1…'). Throws AgeError. */
export function decrypt(file: Uint8Array, identities: string[]): Buffer {
  const keys = identities.map(parseIdentity);
  const header = parseHeader(file);
  checkScryptAlone(header.stanzas);
  let fileKey: Buffer | null = null;
  outer: for (const s of header.stanzas) {
    if (s.args[0] !== STANZA_TYPE) continue; // other recipient types are not ours: ignore them
    if (s.args.length !== 2) throw new AgeError('age-header', 'A recipient stanza has the wrong number of arguments.');
    const enc = b64Canonical(s.args[1] as string);
    if (!enc || enc.length !== XWING.ctLen) throw new AgeError('age-header', 'A recipient stanza carries a malformed key.');
    if (s.body.length !== 16 + TAG) throw new AgeError('age-header', 'A recipient stanza body is the wrong length.');
    for (const sk of keys) {
      let opened: Buffer;
      try {
        opened = openBase(enc, sk, INFO, NONE, s.body);
      } catch (e) {
        if ((e as Error).message.includes('authenticate') || (e as NodeJS.ErrnoException).code === 'ERR_CRYPTO_INVALID_AUTH_TAG') continue;
        throw new AgeError('age-header', 'A recipient stanza carries a key that cannot be used.');
      }
      fileKey = opened;
      break outer;
    }
  }
  if (!fileKey) throw new AgeError('age-no-match', 'None of your keys opens this file.');
  return openWithFileKey(file, header, fileKey);
}
