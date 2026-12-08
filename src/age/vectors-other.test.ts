// Conformance: the rest of age's published vectors. They test the file format (header, MAC, payload) using classical
// X25519 keys, which Cairn refuses, so this file opens the one classical recipient itself and hands the file key to
// Cairn's own parser, MAC check and payload decryptor. The opener below is for these tests only and is never shipped.
import { createHash, createPrivateKey, createPublicKey, diffieHellman, hkdfSync } from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';
import { inflateSync } from 'node:zlib';
import { describe, expect, it } from 'vitest';
import { bech32Decode } from './bech32.js';
import { AgeError, aeadOpen, checkScryptAlone, decrypt, encryptPayload, openWithFileKey, parseHeader, serializeHeader, type Stanza } from './format.js';
import { generateIdentity } from './keys.js';

const DIR = new URL('../../test/vectors/age-other/', import.meta.url);
const NAMES = readdirSync(DIR).filter((n) => n !== 'SOURCE.txt');

function load(name: string) {
  const raw = readFileSync(new URL(name, DIR));
  const sep = raw.indexOf('\n\n');
  const meta = new Map<string, string[]>();
  for (const line of raw.subarray(0, sep).toString('utf8').split('\n')) {
    const i = line.indexOf(': ');
    const key = line.slice(0, i);
    meta.set(key, [...(meta.get(key) ?? []), line.slice(i + 2)]);
  }
  let file = raw.subarray(sep + 2);
  if (meta.get('compressed')?.[0] === 'zlib') file = inflateSync(file);
  const one = (key: string): string | undefined => meta.get(key)?.[0];
  return { file, one, identities: meta.get('identity') ?? [], expectation: one('expect') as string };
}

const sha256 = (b: Uint8Array): string => createHash('sha256').update(b).digest('hex');
const unpadded = (b: Buffer): string => b.toString('base64').replace(/=+$/, '');
const bad = (): never => {
  throw new AgeError('age-header', 'bad X25519 stanza');
};

/** Test only: recover the file key from an X25519 stanza, or null if this key does not open it. */
function unwrapX25519(stanza: Stanza, identity: string): Buffer | null {
  const share = Buffer.from(stanza.args[1] ?? '', 'base64');
  if (stanza.args.length !== 2 || unpadded(share) !== stanza.args[1] || share.length !== 32 || stanza.body.length !== 32) return bad();
  const scalar = (bech32Decode(identity) as { bytes: Buffer }).bytes;
  const mine = createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b656e04220420', 'hex'), scalar]), format: 'der', type: 'pkcs8' });
  const myPublic = createPublicKey(mine).export({ format: 'der', type: 'spki' }).subarray(-32);
  let shared: Buffer;
  try {
    const theirs = createPublicKey({ key: Buffer.concat([Buffer.from('302a300506032b656e032100', 'hex'), share]), format: 'der', type: 'spki' });
    shared = diffieHellman({ privateKey: mine, publicKey: theirs });
  } catch {
    return bad(); // a low-order point
  }
  if (shared.every((b) => b === 0)) return bad();
  const wrapKey = Buffer.from(hkdfSync('sha256', shared, Buffer.concat([share, myPublic]), 'age-encryption.org/v1/X25519', 32));
  try {
    return aeadOpen(wrapKey, Buffer.alloc(12), stanza.body);
  } catch {
    return null;
  }
}

/** The same steps as decrypt(), with the test-only opener in the middle. */
function openClassical(file: Buffer, identities: string[]): Buffer {
  const header = parseHeader(file);
  checkScryptAlone(header.stanzas);
  for (const stanza of header.stanzas) {
    if (stanza.args[0] !== 'X25519') continue;
    for (const identity of identities.filter((i) => i.startsWith('AGE-SECRET-KEY-1'))) {
      const fileKey = unwrapX25519(stanza, identity);
      if (fileKey) return openWithFileKey(file, header, fileKey);
    }
  }
  throw new AgeError('age-no-match', 'no key opens this');
}

function attempt(fn: () => Buffer): Buffer | AgeError {
  try {
    return fn();
  } catch (e) {
    if (e instanceof AgeError) return e;
    throw e;
  }
}

// A known difference from age, which decrypts as it streams. Here the damage comes after a block that is itself intact:
// age releases that block before noticing, while Cairn, which has the whole file, rejects it with one block fewer. The
// number is how many bytes Cairn holds at the failure. decrypt() returns none of it either way.
const RELEASES_LESS: Record<string, number> = {
  stream_no_final_full: 0,
  stream_no_final_two_chunks_full: 65536,
  stream_trailing_garbage_long: 0,
  stream_trailing_garbage_short: 0,
  stream_two_final_chunks: 0,
  stream_two_final_chunks_full: 0,
  stream_two_final_chunks_second: 65536,
};

const CODES: Record<string, string> = { 'no match': 'age-no-match', 'HMAC failure': 'age-hmac', 'header failure': 'age-header', 'payload failure': 'age-payload' };
const armored = NAMES.filter((n) => load(n).one('armored'));
const binary = NAMES.filter((n) => !armored.includes(n));
const mine = generateIdentity().identity;

it('accounts for every vendored vector', () => {
  expect([binary.length, armored.length]).toEqual([67, 37]);
});

describe('age format vectors, through Cairn header, MAC and payload code', () => {
  it.each(binary)('%s', (name) => {
    const v = load(name);
    const result = attempt(() => openClassical(v.file, v.identities));
    if (v.expectation === 'success') {
      expect(result).toBeInstanceOf(Buffer);
      expect(sha256(result as Buffer)).toBe(v.one('payload'));
      // writing it again reproduces the published file byte for byte
      const fileKey = Buffer.from(v.one('file key') as string, 'hex');
      const header = parseHeader(v.file);
      expect(serializeHeader(header.stanzas, fileKey).equals(v.file.subarray(0, header.payloadStart))).toBe(true);
      const payload = v.file.subarray(header.payloadStart);
      expect(encryptPayload(fileKey, payload.subarray(0, 16), result as Buffer).equals(payload)).toBe(true);
    } else {
      expect(result).toBeInstanceOf(AgeError);
      expect((result as AgeError).code).toBe(CODES[v.expectation]);
      const partial = v.one('payload');
      const less = RELEASES_LESS[name];
      if (less !== undefined) {
        expect((result as AgeError).partial.length).toBe(less);
        expect(sha256((result as AgeError).partial)).not.toBe(partial); // if they now agree, take it off the list
      } else if (v.expectation === 'payload failure' && partial) {
        expect(sha256((result as AgeError).partial)).toBe(partial);
      }
    }
  });

  it.each(binary)('%s: the shipped decrypt never opens it with a post-quantum key', (name) => {
    expect(attempt(() => decrypt(load(name).file, [mine]))).toBeInstanceOf(AgeError);
  });
});

// Cairn does not read the ASCII-armored form, so the right answer to every one of these is to refuse it.
describe('armored vectors', () => {
  it.each(armored)('%s: refused', (name) => {
    expect((attempt(() => decrypt(load(name).file, [mine])) as AgeError).code).toBe('age-header');
  });
});
