// HPKE (RFC 9180) base mode with the one suite age's post-quantum recipient uses:
// KEM = MLKEM768-X25519 (id 0x647a, draft-ietf-hpke-pq), KDF = HKDF-SHA256, AEAD = ChaCha20-Poly1305.
import { createCipheriv, createDecipheriv, createHmac } from 'node:crypto';
import { XWING, xwingDecapsulate, xwingEncapsulate } from './xwing.js';

const u16 = (n: number): Buffer => Buffer.from([(n >> 8) & 0xff, n & 0xff]);
const KEM_ID = 0x647a;
const KDF_ID = 0x0001;
const AEAD_ID = 0x0003;
const SUITE = Buffer.concat([Buffer.from('HPKE'), u16(KEM_ID), u16(KDF_ID), u16(AEAD_ID)]);
const V1 = Buffer.from('HPKE-v1');
const NK = 32;
const NN = 12;

const hmac = (key: Uint8Array, ...parts: Uint8Array[]): Buffer => {
  const h = createHmac('sha256', key);
  for (const p of parts) h.update(p);
  return h.digest();
};

const extract = (salt: Uint8Array, ikm: Uint8Array): Buffer => hmac(salt.length ? salt : Buffer.alloc(32), ikm);

function expand(prk: Uint8Array, info: Uint8Array, length: number): Buffer {
  const out: Buffer[] = [];
  let t: Buffer = Buffer.alloc(0);
  for (let i = 1; Buffer.concat(out).length < length; i++) {
    t = hmac(prk, t, info, Buffer.from([i]));
    out.push(t);
  }
  return Buffer.concat(out).subarray(0, length);
}

const labeledExtract = (salt: Uint8Array, label: string, ikm: Uint8Array): Buffer => extract(salt, Buffer.concat([V1, SUITE, Buffer.from(label), ikm]));
const labeledExpand = (prk: Uint8Array, label: string, info: Uint8Array, length: number): Buffer =>
  expand(prk, Buffer.concat([u16(length), V1, SUITE, Buffer.from(label), info]), length);

function keySchedule(sharedSecret: Uint8Array, info: Uint8Array): { key: Buffer; baseNonce: Buffer } {
  const pskIdHash = labeledExtract(Buffer.alloc(0), 'psk_id_hash', Buffer.alloc(0));
  const infoHash = labeledExtract(Buffer.alloc(0), 'info_hash', info);
  const context = Buffer.concat([Buffer.from([0]), pskIdHash, infoHash]); // mode_base = 0
  const secret = labeledExtract(sharedSecret, 'secret', Buffer.alloc(0));
  return { key: labeledExpand(secret, 'key', context, NK), baseNonce: labeledExpand(secret, 'base_nonce', context, NN) };
}

/** HPKE SealBase to a 1216-byte recipient public key. Returns the 1120-byte encapsulated key and the ciphertext. */
export function sealBase(pkR: Uint8Array, info: Uint8Array, aad: Uint8Array, plaintext: Uint8Array): { enc: Buffer; ct: Buffer } {
  const { ss, ct: enc } = xwingEncapsulate(pkR);
  const { key, baseNonce } = keySchedule(ss, info);
  const cipher = createCipheriv('chacha20-poly1305', key, baseNonce, { authTagLength: 16 });
  cipher.setAAD(aad, { plaintextLength: plaintext.length });
  return { enc, ct: Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]) };
}

/** HPKE OpenBase with a 32-byte private key. Throws if the key schedule fails or the ciphertext does not authenticate. */
export function openBase(enc: Uint8Array, skR: Uint8Array, info: Uint8Array, aad: Uint8Array, ct: Uint8Array): Buffer {
  if (enc.length !== XWING.ctLen) throw new RangeError('The encapsulated key is not the right length.');
  const ss = xwingDecapsulate(enc, skR);
  const { key, baseNonce } = keySchedule(ss, info);
  if (ct.length < 16) throw new Error('ciphertext too short');
  const decipher = createDecipheriv('chacha20-poly1305', key, baseNonce, { authTagLength: 16 });
  decipher.setAAD(aad, { plaintextLength: ct.length - 16 });
  decipher.setAuthTag(ct.subarray(ct.length - 16));
  return Buffer.concat([decipher.update(ct.subarray(0, ct.length - 16)), decipher.final()]);
}
