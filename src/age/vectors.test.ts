// Conformance: the age project's own published test vectors (C2SP/CCTV, age/testdata, the "hybrid" files).
// These are the gate for shipping the post-quantum recipient: if one fails, we do not ship our own variant.
import { createHash } from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';
import { inflateSync } from 'node:zlib';
import { describe, expect, it } from 'vitest';
import { AgeError, decrypt } from './format.js';
import { encryptPayload, parseHeader, serializeHeader } from './format.js';

const DIR = new URL('../../test/vectors/age/', import.meta.url);

interface Vector {
  name: string;
  meta: Map<string, string>;
  file: Buffer;
}

function load(name: string): Vector {
  const raw = readFileSync(new URL(name, DIR));
  const sep = raw.indexOf('\n\n');
  const meta = new Map<string, string>();
  for (const line of raw.subarray(0, sep).toString('utf8').split('\n')) {
    const i = line.indexOf(': ');
    meta.set(line.slice(0, i), line.slice(i + 2));
  }
  let file = raw.subarray(sep + 2);
  if (meta.get('compressed') === 'zlib') file = inflateSync(file);
  return { name, meta, file };
}

const sha256 = (b: Uint8Array): string => createHash('sha256').update(b).digest('hex');

// Vectors we deliberately do not run, each with the reason. A new, unexplained file in the folder fails the test below.
const SKIPPED: Record<string, string> = {
  hybrid_x25519_arg: 'needs an X25519 (classical) identity; Cairn refuses classical keys by design',
};

const names = readdirSync(DIR).filter((n) => n !== 'SOURCE.txt');

describe('age post-quantum conformance vectors', () => {
  it('accounts for every vendored vector', () => {
    expect(names.length).toBeGreaterThanOrEqual(17);
    for (const n of Object.keys(SKIPPED)) expect(names).toContain(n);
  });

  for (const name of names.filter((n) => !(n in SKIPPED))) {
    const v = load(name);
    const expectation = v.meta.get('expect');
    it(`${name}: ${expectation}`, () => {
      expect(v.meta.get('armored')).toBeUndefined(); // armor is not implemented; none of the vectors we run use it
      const identity = v.meta.get('identity') as string;
      let result: Buffer | AgeError;
      try {
        result = decrypt(v.file, [identity]);
      } catch (e) {
        if (!(e instanceof AgeError)) throw e;
        result = e;
      }
      switch (expectation) {
        case 'success':
          expect(result).toBeInstanceOf(Buffer);
          expect(sha256(result as Buffer)).toBe(v.meta.get('payload'));
          break;
        case 'no match':
          expect(result).toBeInstanceOf(AgeError);
          expect((result as AgeError).code).toBe('age-no-match');
          break;
        case 'HMAC failure':
          expect((result as AgeError).code).toBe('age-hmac');
          break;
        case 'header failure':
          expect((result as AgeError).code).toBe('age-header');
          break;
        case 'payload failure': {
          expect((result as AgeError).code).toBe('age-payload');
          const want = v.meta.get('payload');
          if (want) expect(sha256((result as AgeError).partial)).toBe(want);
          break;
        }
        default:
          throw new Error(`unknown expectation "${expectation}"`);
      }
    });

    if (expectation === 'success') {
      it(`${name}: re-writing the parsed file reproduces it exactly`, () => {
        const fileKey = Buffer.from(v.meta.get('file key') as string, 'hex');
        const h = parseHeader(v.file);
        const rewritten = serializeHeader(h.stanzas, fileKey);
        expect(rewritten.equals(v.file.subarray(0, h.payloadStart))).toBe(true);
        const payload = v.file.subarray(h.payloadStart);
        const again = encryptPayload(fileKey, payload.subarray(0, 16), decrypt(v.file, [v.meta.get('identity') as string]));
        expect(again.equals(payload)).toBe(true);
      });
    }
  }
});
