import { describe, expect, it } from 'vitest';
import { generateIdentity } from './age/keys.js';
import { signerId, signingPublicKeys, signMessage, verifyMessage } from './signing.js';

const alice = generateIdentity().identity;
const mallory = generateIdentity().identity;
const message = Buffer.from('the store');
const keys = signingPublicKeys(alice);
const good = signMessage(alice, message);

describe('signing', () => {
  it('verifies its own signature, with keys that are the same every time', () => {
    expect(verifyMessage(keys, message, good)).toBe(true);
    expect(signingPublicKeys(alice).equals(keys)).toBe(true);
    expect(signerId(keys)).toMatch(/^[0-9a-f]{64}$/);
    expect(signerId(signingPublicKeys(mallory))).not.toBe(signerId(keys));
  });

  it('rejects another message or another signer', () => {
    expect(verifyMessage(keys, Buffer.from('another store'), good)).toBe(false);
    expect(verifyMessage(keys, message, signMessage(mallory, message))).toBe(false);
  });

  it('needs both signatures', () => {
    const forged = signMessage(mallory, message);
    expect(verifyMessage(keys, message, { ed: good.ed, mldsa: forged.mldsa })).toBe(false);
    expect(verifyMessage(keys, message, { ed: forged.ed, mldsa: good.mldsa })).toBe(false);
  });

  it('returns false, without throwing, for malformed input', () => {
    expect(verifyMessage(keys.subarray(1), message, good)).toBe(false);
    expect(verifyMessage(keys, message, { ed: Buffer.alloc(0), mldsa: Buffer.alloc(0) })).toBe(false);
  });
});
