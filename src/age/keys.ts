import { randomBytes } from 'node:crypto';
import { CairnError } from '../errors.js';
import { bech32Decode, bech32Encode } from './bech32.js';
import { XWING, xwingPublicKey } from './xwing.js';

const IDENTITY_HRP = 'age-secret-key-pq-';
const RECIPIENT_HRP = 'age1pq';

// Error messages never include the string that was rejected: an identity is a secret.

/** A new post-quantum identity (secret, 'AGE-SECRET-KEY-PQ-1…') and its recipient (public, 'age1pq1…'). */
export function generateIdentity(): { identity: string; recipient: string } {
  const sk = randomBytes(XWING.skLen);
  return { identity: bech32Encode(IDENTITY_HRP, sk, true), recipient: bech32Encode(RECIPIENT_HRP, xwingPublicKey(sk)) };
}

/** The 32-byte private key inside an identity string. */
export function parseIdentity(identity: string): Buffer {
  const d = bech32Decode(identity.trim());
  if (!d || d.hrp !== IDENTITY_HRP || d.bytes.length !== XWING.skLen) {
    throw new CairnError('bad-identity', 'That is not a post-quantum age identity (it should start AGE-SECRET-KEY-PQ-1).');
  }
  return d.bytes;
}

/** The 1216-byte public key inside a recipient string. Classical (age1…) recipients are refused. */
export function parseRecipient(recipient: string): Buffer {
  const d = bech32Decode(recipient.trim());
  if (!d || d.hrp !== RECIPIENT_HRP || d.bytes.length !== XWING.pkLen) {
    throw new CairnError('bad-recipient', 'That is not a post-quantum age recipient (it should start age1pq1). Cairn does not accept classical recipients.');
  }
  return d.bytes;
}

/** The recipient (public) string for an identity. */
export function recipientOf(identity: string): string {
  return bech32Encode(RECIPIENT_HRP, xwingPublicKey(parseIdentity(identity)));
}
