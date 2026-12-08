// age's passphrase recipient ("scrypt", c2sp.org/age): the file key is wrapped under a key stretched from the
// passphrase with scrypt. Symmetric, so a quantum computer does not break it; its strength is the passphrase's.
// A file made here opens with `age -d`, which will ask for the passphrase.
import { randomBytes, scryptSync } from 'node:crypto';
import { aeadOpen, aeadSeal, AgeError, checkScryptAlone, encryptPayload, openWithFileKey, parseHeader, serializeHeader } from './format.js';

const LABEL = Buffer.from('age-encryption.org/v1/scrypt');
const ZERO_NONCE = Buffer.alloc(12);
/** 2^18, the age program's own default: about a second and 256 MiB per attempt. */
export const DEFAULT_LOG_N = 18;
const MAX_LOG_N = 22;

const b64 = (b: Uint8Array): string => Buffer.from(b).toString('base64').replace(/=+$/, '');

function wrapKey(passphrase: string, salt: Buffer, logN: number): Buffer {
  const N = 2 ** logN;
  return scryptSync(Buffer.from(passphrase, 'utf8'), Buffer.concat([LABEL, salt]), 32, { N, r: 8, p: 1, maxmem: 128 * 8 * N * 2 });
}

export function encryptWithPassphrase(plaintext: Uint8Array, passphrase: string, logN: number = DEFAULT_LOG_N): Buffer {
  if (!Number.isInteger(logN) || logN < 1 || logN > MAX_LOG_N) throw new RangeError('The work factor is out of range.');
  const fileKey = randomBytes(16);
  const salt = randomBytes(16);
  const body = aeadSeal(wrapKey(passphrase, salt, logN), ZERO_NONCE, fileKey);
  const header = serializeHeader([{ args: ['scrypt', b64(salt), String(logN)], body }], fileKey);
  return Buffer.concat([header, encryptPayload(fileKey, randomBytes(16), plaintext)]);
}

/** Throws AgeError: 'age-no-match' for a wrong passphrase. */
export function decryptWithPassphrase(file: Uint8Array, passphrase: string): Buffer {
  const header = parseHeader(file);
  checkScryptAlone(header.stanzas);
  const s = header.stanzas[0];
  if (!s || s.args[0] !== 'scrypt') throw new AgeError('age-no-match', 'This file is not protected by a passphrase.');
  const bad = (why: string): never => {
    throw new AgeError('age-header', `The passphrase stanza is not valid (${why}).`);
  };
  if (s.args.length !== 3) bad('wrong number of arguments');
  const [, saltText, workText] = s.args as [string, string, string];
  const salt = Buffer.from(saltText, 'base64');
  if (salt.length !== 16 || b64(salt) !== saltText) bad('the salt is malformed');
  // Bounded before use: an attacker-chosen work factor would otherwise exhaust memory.
  if (!/^[1-9][0-9]?$/.test(workText) || Number(workText) > MAX_LOG_N) bad('the work factor is malformed or too large');
  if (s.body.length !== 32) bad('the body is the wrong length');
  let fileKey: Buffer;
  try {
    fileKey = aeadOpen(wrapKey(passphrase, salt, Number(workText)), ZERO_NONCE, s.body);
  } catch {
    throw new AgeError('age-no-match', 'Wrong passphrase.');
  }
  return openWithFileKey(file, header, fileKey);
}
