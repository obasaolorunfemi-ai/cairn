import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { bech32Decode, bech32Encode } from './bech32.js';
import { generateIdentity, parseIdentity, parseRecipient, recipientOf } from './keys.js';

const spec = JSON.parse(readFileSync(new URL('../../test/fixtures/spec-example.json', import.meta.url), 'utf8')) as {
  identity: string;
  recipient: string;
};

describe('bech32 (no length limit)', () => {
  // Valid strings from BIP 173.
  it.each(['A12UEL5L', 'a12uel5l', 'abcdef1qpzry9x8gf2tvdw0s3jn54khce6mua7lmqqqxw', '?1ezyfcl'])('accepts %s', (s) => {
    expect(bech32Decode(s)).not.toBeNull();
  });

  it.each([
    'A1G7SGD8L', // wrong checksum
    'a12UEL5L', // mixed case
    'pzry9x0s0muk', // no separator
    '1pzry9x0s0muk', // empty human-readable part
    'x1b4n0q5v', // invalid data character
    'li1dgmt3', // too short for a checksum
  ])('rejects %s', (s) => {
    expect(bech32Decode(s)).toBeNull();
  });

  it('round-trips long data and keeps case', () => {
    const bytes = Buffer.from(Array.from({ length: 1216 }, (_, i) => (i * 7) & 0xff));
    const lower = bech32Encode('age1pq', bytes);
    expect(bech32Decode(lower)).toMatchObject({ hrp: 'age1pq', upper: false });
    expect(Buffer.compare(bech32Decode(lower)!.bytes, bytes)).toBe(0);
    expect(bech32Decode(lower.toUpperCase())!.upper).toBe(true);
  });
});

describe('keys', () => {
  it('derives the spec example recipient from the spec example identity (X-Wing known answer)', () => {
    expect(recipientOf(spec.identity)).toBe(spec.recipient);
  });

  it('generates a matching pair of the right shape', () => {
    const { identity, recipient } = generateIdentity();
    expect(identity.startsWith('AGE-SECRET-KEY-PQ-1')).toBe(true);
    expect(recipient.startsWith('age1pq1')).toBe(true);
    expect(recipientOf(identity)).toBe(recipient);
    expect(parseRecipient(recipient)).toHaveLength(1216);
    expect(parseIdentity(identity)).toHaveLength(32);
  });

  it('refuses classical recipients and never echoes a rejected key', () => {
    const classical = 'age1qyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqs3290gq';
    expect(() => parseRecipient(classical)).toThrow(/post-quantum/);
    const bad = 'AGE-SECRET-KEY-1RTLVCZD3RRYHLC3CXMAQNMDRJU2DTHRZZXGQCX0HJX6PPPNSPUDQ7JTZ0H';
    try {
      parseIdentity(bad);
      throw new Error('should have thrown');
    } catch (e) {
      expect((e as Error).message).not.toContain(bad);
      expect((e as Error).message).not.toContain(bad.slice(-20));
    }
  });
});
