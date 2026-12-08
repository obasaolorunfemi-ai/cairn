// X-Wing: ML-KEM-768 + X25519 with a SHA3-256 combiner, as written in draft-connolly-cfrg-xwing-kem (section 5).
// Built only from Node's own primitives (OpenSSL 3.5): ML-KEM, X25519, SHAKE256, SHA3-256. No cryptography of our own.
import { createHash, createPrivateKey, createPublicKey, decapsulate, diffieHellman, encapsulate, generateKeyPairSync, type KeyObject } from 'node:crypto';

export const XWING = { skLen: 32, pkLen: 1216, ctLen: 1120, ssLen: 32 } as const;

const MLKEM_PK_LEN = 1184;
const MLKEM_CT_LEN = 1088;
// DER wrappers Node needs to import raw keys. The ML-KEM private key is the 64-byte seed form (d || z).
const MLKEM_PKCS8_SEED = Buffer.from('3054020100300b060960864801650304040204428040', 'hex');
const MLKEM_SPKI = Buffer.from('308204b2300b0609608648016503040402038204a100', 'hex');
const X25519_PKCS8 = Buffer.from('302e020100300506032b656e04220420', 'hex');
const X25519_SPKI = Buffer.from('302a300506032b656e032100', 'hex');
const LABEL = Buffer.from('5c2e2f2f5e5c', 'hex'); // "\.//^\"

const rawPublic = (key: KeyObject, len: number): Buffer => {
  const der = createPublicKey(key).export({ format: 'der', type: 'spki' }) as Buffer;
  return der.subarray(der.length - len);
};

function expand(sk: Uint8Array): { mlkemPrivate: KeyObject; x25519Private: KeyObject; pkM: Buffer; pkX: Buffer } {
  if (sk.length !== XWING.skLen) throw new RangeError('An X-Wing private key is 32 bytes.');
  const expanded = createHash('shake256', { outputLength: 96 }).update(sk).digest();
  const mlkemPrivate = createPrivateKey({ key: Buffer.concat([MLKEM_PKCS8_SEED, expanded.subarray(0, 64)]), format: 'der', type: 'pkcs8' });
  const x25519Private = createPrivateKey({ key: Buffer.concat([X25519_PKCS8, expanded.subarray(64, 96)]), format: 'der', type: 'pkcs8' });
  return { mlkemPrivate, x25519Private, pkM: rawPublic(mlkemPrivate, MLKEM_PK_LEN), pkX: rawPublic(x25519Private, 32) };
}

const x25519Public = (raw: Uint8Array): KeyObject => createPublicKey({ key: Buffer.concat([X25519_SPKI, raw]), format: 'der', type: 'spki' });

function combine(ssM: Uint8Array, ssX: Uint8Array, ctX: Uint8Array, pkX: Uint8Array): Buffer {
  return createHash('sha3-256').update(ssM).update(ssX).update(ctX).update(pkX).update(LABEL).digest();
}

/** The 1216-byte public key for a 32-byte private key. */
export function xwingPublicKey(sk: Uint8Array): Buffer {
  const { pkM, pkX } = expand(sk);
  return Buffer.concat([pkM, pkX]);
}

/** Encapsulate to a public key: returns the 32-byte shared secret and the 1120-byte ciphertext. */
export function xwingEncapsulate(pk: Uint8Array): { ss: Buffer; ct: Buffer } {
  if (pk.length !== XWING.pkLen) throw new RangeError('An X-Wing public key is 1216 bytes.');
  const pkM = pk.subarray(0, MLKEM_PK_LEN);
  const pkX = pk.subarray(MLKEM_PK_LEN);
  const ek = generateKeyPairSync('x25519');
  const ctX = rawPublic(ek.privateKey, 32);
  const ssX = diffieHellman({ privateKey: ek.privateKey, publicKey: x25519Public(pkX) });
  const mlkemPublic = createPublicKey({ key: Buffer.concat([MLKEM_SPKI, pkM]), format: 'der', type: 'spki' });
  const { ciphertext: ctM, sharedKey: ssM } = encapsulate(mlkemPublic);
  return { ss: combine(ssM, ssX, ctX, pkX), ct: Buffer.concat([ctM, ctX]) };
}

/** Recover the shared secret. Throws if the X25519 part is a point that gives the forbidden all-zero secret. */
export function xwingDecapsulate(ct: Uint8Array, sk: Uint8Array): Buffer {
  if (ct.length !== XWING.ctLen) throw new RangeError('An X-Wing ciphertext is 1120 bytes.');
  const { mlkemPrivate, x25519Private, pkX } = expand(sk);
  const ctM = ct.subarray(0, MLKEM_CT_LEN);
  const ctX = ct.subarray(MLKEM_CT_LEN);
  const ssM = decapsulate(mlkemPrivate, ctM);
  const ssX = diffieHellman({ privateKey: x25519Private, publicKey: x25519Public(ctX) });
  return combine(ssM, ssX, ctX, pkX);
}
