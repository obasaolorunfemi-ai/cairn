// Signatures that say which member saved something. age encrypts but does not sign.
// Hybrid: Ed25519 and ML-DSA-65 (post-quantum), and BOTH must verify. Both keys are derived from the member's one
// private key, so there is nothing new to store or back up.
import { createHash, createPrivateKey, createPublicKey, hkdfSync, sign, verify, type KeyObject } from 'node:crypto';
import { parseIdentity } from './age/keys.js';

// DER wrappers around the raw bytes: private keys from a 32-byte seed, public keys from their raw form.
const ALGORITHMS = {
  ed: { pkcs8: '302e020100300506032b657004220420', spki: '302a300506032b6570032100', label: 'cairn/sign/ed25519/v1', publicLength: 32 },
  mldsa: { pkcs8: '3034020100300b060960864801650304031204228020', spki: '308207b2300b0609608648016503040312038207a100', label: 'cairn/sign/ml-dsa-65/v1', publicLength: 1952 },
} as const;

export interface Signature {
  ed: Buffer;
  mldsa: Buffer;
}

function privateKey(identity: string, a: (typeof ALGORITHMS)[keyof typeof ALGORITHMS]): KeyObject {
  const seed = Buffer.from(hkdfSync('sha256', parseIdentity(identity), '', a.label, 32));
  return createPrivateKey({ key: Buffer.concat([Buffer.from(a.pkcs8, 'hex'), seed]), format: 'der', type: 'pkcs8' });
}

const rawPublic = (key: KeyObject, length: number): Buffer => createPublicKey(key).export({ format: 'der', type: 'spki' }).subarray(-length);

/** The raw public keys, Ed25519 then ML-DSA-65. Public: safe to commit. */
export function signingPublicKeys(identity: string): Buffer {
  const { ed, mldsa } = ALGORITHMS;
  return Buffer.concat([rawPublic(privateKey(identity, ed), ed.publicLength), rawPublic(privateKey(identity, mldsa), mldsa.publicLength)]);
}

/** A short stand-in for the public keys, for a member list to pin. */
export const signerId = (publicKeys: Uint8Array): string => createHash('sha256').update(publicKeys).digest('hex');

export function signMessage(identity: string, message: Uint8Array): Signature {
  return {
    ed: sign(null, message, privateKey(identity, ALGORITHMS.ed)),
    mldsa: sign(null, message, privateKey(identity, ALGORITHMS.mldsa)),
  };
}

/** True only if both signatures are valid. The caller must first check the public keys against a pinned signerId. */
export function verifyMessage(publicKeys: Uint8Array, message: Uint8Array, signature: Signature): boolean {
  const { ed, mldsa } = ALGORITHMS;
  if (publicKeys.length !== ed.publicLength + mldsa.publicLength) return false;
  const check = (a: typeof ed | typeof mldsa, raw: Uint8Array, sig: Buffer): boolean => {
    try {
      const key = createPublicKey({ key: Buffer.concat([Buffer.from(a.spki, 'hex'), raw]), format: 'der', type: 'spki' });
      return verify(null, message, key, sig);
    } catch {
      return false;
    }
  };
  return check(ed, publicKeys.subarray(0, ed.publicLength), signature.ed) && check(mldsa, publicKeys.subarray(ed.publicLength), signature.mldsa);
}
