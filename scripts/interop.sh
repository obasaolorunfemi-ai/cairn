#!/usr/bin/env bash
# Both-direction interoperability check against the real `age` program (version 1.3 or later, which has post-quantum keys).
# Not part of `npm test`: it needs age installed. Run after `npm run build`.
#   cairn encrypts -> age decrypts, and age encrypts -> cairn decrypts.
set -euo pipefail
cd "$(dirname "$0")/.."

command -v age >/dev/null && command -v age-keygen >/dev/null || { echo "age and age-keygen (1.3 or later) are not installed; nothing was checked." >&2; exit 2; }
age --version
work="$(mktemp -d)"; trap 'rm -rf "$work"' EXIT
head -c 150000 /dev/urandom > "$work/plain"   # spans three 64 KiB blocks

# A post-quantum identity made by age.
age-keygen -pq -o "$work/age.key" 2> /dev/null
recipient="$(age-keygen -y "$work/age.key")"
case "$recipient" in age1pq1*) ;; *) echo "age did not produce a post-quantum recipient: $recipient" >&2; exit 1;; esac
identity="$(grep '^AGE-SECRET-KEY-PQ-1' "$work/age.key")"

# age -> cairn
age -r "$recipient" -o "$work/by-age" "$work/plain"
ID="$identity" node --input-type=module -e "
import { readFileSync, writeFileSync } from 'node:fs';
import { decrypt } from './dist/age/index.js';
writeFileSync('$work/opened-by-cairn', decrypt(readFileSync('$work/by-age'), [process.env.ID]));
"
cmp "$work/plain" "$work/opened-by-cairn"
echo "age -> cairn: identical"

# cairn -> age
R="$recipient" node --input-type=module -e "
import { readFileSync, writeFileSync } from 'node:fs';
import { encrypt } from './dist/age/index.js';
writeFileSync('$work/by-cairn', encrypt(readFileSync('$work/plain'), [process.env.R]));
"
age -d -i "$work/age.key" -o "$work/opened-by-age" "$work/by-cairn"
cmp "$work/plain" "$work/opened-by-age"
echo "cairn -> age: identical"

# Both sides must derive the same public key from the same private key.
ID="$identity" R="$recipient" node --input-type=module -e "
import { recipientOf } from './dist/age/index.js';
if (recipientOf(process.env.ID) !== process.env.R) throw new Error('cairn derives a different recipient from an age key');
"
node --input-type=module -e "
import { writeFileSync } from 'node:fs';
import { generateIdentity } from './dist/age/index.js';
const { identity, recipient } = generateIdentity();
writeFileSync('$work/cairn.key', identity + '\\n', { mode: 0o600 });
writeFileSync('$work/cairn.pub', recipient + '\\n');
"
age-keygen -y "$work/cairn.key" | cmp - "$work/cairn.pub"
echo "same recipient derived from a key, in both directions"

# Several recipients, and the awkward sizes: empty, one full block, one byte over.
for size in 0 65536 65537; do
  : > "$work/p"; [ "$size" = 0 ] || head -c "$size" /dev/urandom > "$work/p"   # macOS head refuses -c 0
  R="$recipient" node --input-type=module -e "
  import { readFileSync, writeFileSync } from 'node:fs';
  import { encrypt } from './dist/age/index.js';
  writeFileSync('$work/c', encrypt(readFileSync('$work/p'), [process.env.R, readFileSync('$work/cairn.pub', 'utf8').trim()]));
  "
  for key in age.key cairn.key; do age -d -i "$work/$key" "$work/c" | cmp - "$work/p"; done
  age -r "$recipient" -R "$work/cairn.pub" -o "$work/a" "$work/p"
  ID="$(cat "$work/cairn.key")" node --input-type=module -e "
  import { readFileSync } from 'node:fs';
  import { decrypt } from './dist/age/index.js';
  if (!decrypt(readFileSync('$work/a'), [process.env.ID]).equals(readFileSync('$work/p'))) throw new Error('differs');
  "
  echo "two recipients, $size bytes: both directions identical"
done

# Passphrases (the format of the key file). age only reads them from a terminal.
export PASS="interop throwaway passphrase"
node --input-type=module -e "
import { writeFileSync } from 'node:fs';
import { KeyFile, initStore, setSecret, memoryIdentityStore, FileTrustStore } from './dist/index.js';
const keys = new KeyFile('$work/home');
const { identity } = keys.create(process.env.PASS);
writeFileSync('$work/identity', identity + '\\n', { mode: 0o600 });
const ctx = { dir: '$work', identity: memoryIdentityStore(identity), trust: new FileTrustStore('$work/home') };
initStore(ctx, 'tester');
setSecret(ctx, 'DUMMY', 'dummy-value-for-interop');
"
python3 -I scripts/answer-prompt.py age -d -o "$work/identity-by-age" "$work/home/identity.age"
cmp "$work/identity" "$work/identity-by-age"
echo "cairn key file -> age: identical"

python3 -I scripts/answer-prompt.py age -p -o "$work/pass-by-age" "$work/plain"
node --input-type=module -e "
import { readFileSync, writeFileSync } from 'node:fs';
import { decryptWithPassphrase } from './dist/age/index.js';
writeFileSync('$work/pass-opened', decryptWithPassphrase(readFileSync('$work/pass-by-age'), process.env.PASS));
"
cmp "$work/plain" "$work/pass-opened"
echo "age passphrase file -> cairn: identical"

# The emergency route the README promises: age alone, with the passphrase-protected key file, opens a real store.
python3 -I scripts/answer-prompt.py age -d -i "$work/home/identity.age" -o "$work/store-by-age" "$work/cairn.secrets.age"
grep -q 'dummy-value-for-interop' "$work/store-by-age"
echo "age opens a Cairn store using the Cairn key file"
echo "all interoperability checks passed"
