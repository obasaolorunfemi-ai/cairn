import { createHash } from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';
import { inflateSync } from 'node:zlib';
import { describe, expect, it } from 'vitest';
import { AgeError } from './format.js';
import { decryptWithPassphrase, encryptWithPassphrase } from './passphrase.js';

const DIR = new URL('../../test/vectors/age-passphrase/', import.meta.url);
const CODES: Record<string, string> = { 'no match': 'age-no-match', 'header failure': 'age-header', 'HMAC failure': 'age-hmac', 'payload failure': 'age-payload' };

describe('age passphrase conformance vectors', () => {
  const names = readdirSync(DIR).filter((n) => n !== 'SOURCE.txt');

  it('has the whole set', () => {
    expect(names.length).toBe(25);
  });

  for (const name of names) {
    const raw = readFileSync(new URL(name, DIR));
    const sep = raw.indexOf('\n\n');
    const meta = new Map(raw.subarray(0, sep).toString('utf8').split('\n').map((l) => [l.slice(0, l.indexOf(': ')), l.slice(l.indexOf(': ') + 2)]));
    const file = meta.get('compressed') === 'zlib' ? inflateSync(raw.subarray(sep + 2)) : raw.subarray(sep + 2);
    const expected = meta.get('expect') as string;

    it(`${name}: ${expected}`, () => {
      let result: Buffer | AgeError;
      try {
        result = decryptWithPassphrase(file, meta.get('passphrase') ?? 'password');
      } catch (e) {
        if (!(e instanceof AgeError)) throw e;
        result = e;
      }
      if (expected === 'success') expect(createHash('sha256').update(result as Buffer).digest('hex')).toBe(meta.get('payload'));
      else expect((result as AgeError).code).toBe(CODES[expected]);
    }, 30_000);
  }
});

describe('passphrase encryption', () => {
  it('round-trips, and a wrong passphrase is told apart from damage', () => {
    const f = encryptWithPassphrase(Buffer.from('hello'), 'correct horse battery', 10);
    expect(decryptWithPassphrase(f, 'correct horse battery').toString()).toBe('hello');
    expect(() => decryptWithPassphrase(f, 'wrong horse battery')).toThrow(/Wrong passphrase/);
    expect(f.includes('hello')).toBe(false);
  });
});
