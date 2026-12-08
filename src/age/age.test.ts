import { createCipheriv, hkdfSync, randomBytes } from 'node:crypto';
import { inspect } from 'node:util';
import { describe, expect, it } from 'vitest';
import { AgeError, decrypt, encrypt, serializeHeader } from './format.js';
import { sealBase } from './hpke.js';
import { generateIdentity, parseRecipient } from './keys.js';

const alice = generateIdentity();
const bob = generateIdentity();
const carol = generateIdentity();

function code(fn: () => unknown): string {
  try {
    fn();
  } catch (e) {
    if (e instanceof AgeError) return e.code;
    throw e;
  }
  return 'no error';
}

/** Offsets of the three regions of a one-recipient file: the stanza body, the MAC line, and the payload. */
function regions(file: Buffer): { stanzaBody: number; mac: number; payload: number } {
  const text = file.toString('latin1');
  const macLine = text.indexOf('\n--- ') + 5;
  const payload = text.indexOf('\n', macLine) + 1;
  const bodyStart = text.indexOf('\n', text.indexOf('-> ')) + 1;
  return { stanzaBody: bodyStart, mac: macLine, payload };
}

const flip = (file: Buffer, at: number): Buffer => {
  const copy = Buffer.from(file);
  copy[at] = (copy[at] as number) ^ 1;
  return copy;
};

/** Change one base64 character to a different base64 character, so the header still parses. */
const swapB64 = (file: Buffer, at: number): Buffer => {
  const copy = Buffer.from(file);
  copy[at] = copy[at] === 0x41 ? 0x42 : 0x41; // 'A' or 'B'
  return copy;
};

describe('encrypt / decrypt', () => {
  it('round-trips text', () => {
    const f = encrypt(Buffer.from('API_KEY=sk_live_abc123'), [alice.recipient]);
    expect(decrypt(f, [alice.identity]).toString()).toBe('API_KEY=sk_live_abc123');
  });

  it('round-trips an empty payload', () => {
    expect(decrypt(encrypt(Buffer.alloc(0), [alice.recipient]), [alice.identity])).toHaveLength(0);
  });

  it.each([1, 65535, 65536, 65537, 131072, 200000])('round-trips %i bytes (chunk boundaries)', (n) => {
    const data = Buffer.alloc(n, 0x61);
    for (let i = 0; i < n; i += 997) data[i] = i & 0xff;
    expect(decrypt(encrypt(data, [alice.recipient]), [alice.identity]).equals(data)).toBe(true);
  });

  it('opens for each of several recipients, and for nobody else', () => {
    const f = encrypt(Buffer.from('shared'), [alice.recipient, bob.recipient]);
    expect(decrypt(f, [alice.identity]).toString()).toBe('shared');
    expect(decrypt(f, [bob.identity]).toString()).toBe('shared');
    expect(decrypt(f, [carol.identity, bob.identity]).toString()).toBe('shared');
    expect(code(() => decrypt(f, [carol.identity]))).toBe('age-no-match');
  });

  it('never repeats a ciphertext for the same input', () => {
    const a = encrypt(Buffer.from('same'), [alice.recipient]);
    const b = encrypt(Buffer.from('same'), [alice.recipient]);
    expect(a.equals(b)).toBe(false);
  });

  it('does not leak the plaintext into the file', () => {
    const f = encrypt(Buffer.from('correct horse battery staple'), [alice.recipient]);
    expect(f.includes('correct horse')).toBe(false);
  });

  it('refuses an empty recipient list and classical recipients', () => {
    expect(() => encrypt(Buffer.from('x'), [])).toThrow(/nobody/);
    expect(() => encrypt(Buffer.from('x'), ['age1qyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqs3290gq'])).toThrow(/post-quantum/);
  });
});

describe('tampering is detected, in every region', () => {
  const plain = Buffer.alloc(70000, 0x42); // two chunks
  const file = encrypt(plain, [alice.recipient]);
  const r = regions(file);

  it('a changed stanza body means the key no longer opens it', () => {
    expect(code(() => decrypt(swapB64(file, r.stanzaBody + 3), [alice.identity]))).toBe('age-no-match');
  });

  it('a changed MAC is caught as an altered header', () => {
    expect(code(() => decrypt(swapB64(file, r.mac + 3), [alice.identity]))).toBe('age-hmac');
  });

  it('a changed stanza argument that still parses is caught by the MAC or the key schedule, never accepted', () => {
    const text = file.toString('latin1');
    const argStart = text.indexOf('mlkem768x25519 ') + 15;
    const out = code(() => decrypt(flip(file, argStart + 5), [alice.identity]));
    expect(['age-no-match', 'age-header', 'age-hmac']).toContain(out);
  });

  it('every byte flipped in the payload is caught', () => {
    for (const at of [r.payload, r.payload + 16, r.payload + 17, r.payload + 65551, file.length - 1]) {
      expect(code(() => decrypt(flip(file, at), [alice.identity]))).toBe('age-payload');
    }
  });

  it('a cut-off file is caught', () => {
    expect(code(() => decrypt(file.subarray(0, file.length - 1), [alice.identity]))).toBe('age-payload');
    expect(code(() => decrypt(file.subarray(0, r.payload + 16 + 65552), [alice.identity]))).toBe('age-payload'); // exactly the first chunk
    expect(code(() => decrypt(file.subarray(0, r.payload), [alice.identity]))).toBe('age-header'); // not even a nonce
    expect(code(() => decrypt(file.subarray(0, r.payload + 16), [alice.identity]))).toBe('age-payload');
  });

  it('extra bytes after the end are caught', () => {
    expect(code(() => decrypt(Buffer.concat([file, Buffer.from('x')]), [alice.identity]))).toBe('age-payload');
  });

  it('chunks swapped or repeated are caught', () => {
    const body = file.subarray(r.payload + 16);
    const first = body.subarray(0, 65552);
    const second = body.subarray(65552);
    const swapped = Buffer.concat([file.subarray(0, r.payload + 16), second, first]);
    expect(code(() => decrypt(swapped, [alice.identity]))).toBe('age-payload');
  });

  it('a damaged file reports how much was released before the failure, and decrypt returns none of it', () => {
    let err: AgeError | undefined;
    try {
      decrypt(flip(file, file.length - 1), [alice.identity]);
    } catch (e) {
      err = e as AgeError;
    }
    expect(err?.partial.length).toBe(65536); // first chunk authenticated, second did not
    // a logged error must not print any of it
    expect(inspect(err, { depth: 5 })).not.toMatch(/partial|<Buffer/);
    expect(JSON.stringify(err)).not.toContain('partial');
  });

  it('garbage in is a header error, not a crash', () => {
    for (const junk of ['', 'hello', 'age-encryption.org/v1\n', 'age-encryption.org/v1\n--- AAAA\n']) {
      expect(code(() => decrypt(Buffer.from(junk), [alice.identity]))).toBe('age-header');
    }
  });

  it('a well-formed header with no recipients is a header error', () => {
    const empty = serializeHeader([], randomBytes(16));
    expect(code(() => decrypt(Buffer.concat([empty, randomBytes(32)]), [alice.identity]))).toBe('age-header');
  });

  it('error messages never contain secret material', () => {
    try {
      decrypt(flip(file, r.stanzaBody), [alice.identity]);
    } catch (e) {
      expect((e as Error).message).not.toContain(alice.identity);
    }
  });

  it('a stream that ends in an empty block after full blocks is rejected (age forbids it)', () => {
    const fileKey = randomBytes(16);
    const { enc, ct } = sealBase(parseRecipient(alice.recipient), Buffer.from('age-encryption.org/mlkem768x25519'), Buffer.alloc(0), fileKey);
    const header = serializeHeader([{ args: ['mlkem768x25519', enc.toString('base64').replace(/=+$/, '')], body: ct }], fileKey);
    const nonce = randomBytes(16);
    const key = Buffer.from(hkdfSync('sha256', fileKey, nonce, 'payload', 32));
    const block = (index: number, last: boolean, data: Buffer): Buffer => {
      const n = Buffer.alloc(12);
      n.writeBigUInt64BE(BigInt(index), 3);
      n[11] = last ? 1 : 0;
      const c = createCipheriv('chacha20-poly1305', key, n, { authTagLength: 16 });
      return Buffer.concat([c.update(data), c.final(), c.getAuthTag()]);
    };
    const bad = Buffer.concat([header, nonce, block(0, false, Buffer.alloc(65536, 1)), block(1, true, Buffer.alloc(0))]);
    expect(code(() => decrypt(bad, [alice.identity]))).toBe('age-payload');
    const good = Buffer.concat([header, nonce, block(0, true, Buffer.alloc(65536, 1))]);
    expect(decrypt(good, [alice.identity])).toHaveLength(65536);
  });
});
