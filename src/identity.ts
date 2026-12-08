// Where this person's private key lives: a file protected by a passphrase, in age's own format, so `age -d` can open it
// in an emergency. Without the passphrase the file is useless, which is the point: programs running as you can read it.
//
// Limits: a program that records your keystrokes, or reads the memory of a process holding the unlocked key, gets it
// anyway. The passphrase's strength is all that protects a copied file.
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { AgeError } from './age/format.js';
import { generateIdentity, parseIdentity, recipientOf } from './age/keys.js';
import { decryptWithPassphrase, DEFAULT_LOG_N, encryptWithPassphrase } from './age/passphrase.js';
import { CairnError } from './errors.js';
import { trustHome } from './trust.js';

export const MIN_PASSPHRASE = 12;

export class KeyFile {
  readonly file: string;
  constructor(
    private readonly home: string = trustHome(),
    private readonly logN: number = DEFAULT_LOG_N,
  ) {
    this.file = join(home, 'identity.age');
  }

  exists(): boolean {
    return existsSync(this.file);
  }

  /** Make a new key and save it under the passphrase. Never replaces an existing one. */
  create(passphrase: string): { identity: string; recipient: string } {
    if (passphrase.length < MIN_PASSPHRASE) {
      throw new CairnError('weak-passphrase', `Use a passphrase of at least ${MIN_PASSPHRASE} characters; a few unrelated words work well. Nothing was created.`);
    }
    const pair = generateIdentity();
    mkdirSync(this.home, { recursive: true, mode: 0o700 });
    try {
      writeFileSync(this.file, encryptWithPassphrase(Buffer.from(`${pair.identity}\n`), passphrase, this.logN), { mode: 0o600, flag: 'wx' });
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === 'EEXIST') throw new CairnError('identity-exists', `There is already a key at ${this.file}; it was left alone.`);
      throw e;
    }
    return pair;
  }

  unlock(passphrase: string): string {
    if (!this.exists()) throw new CairnError('no-identity', 'You have no key yet. Run "cairn whoami" to make one.');
    let identity: string;
    try {
      identity = decryptWithPassphrase(readFileSync(this.file), passphrase).toString('utf8').trim();
    } catch (e) {
      if (e instanceof AgeError && e.code === 'age-no-match') throw new CairnError('wrong-passphrase', 'Wrong passphrase.');
      throw new CairnError('bad-identity', `The key file at ${this.file} is damaged.`);
    }
    parseIdentity(identity);
    return identity;
  }
}

/** An unlocked key held in memory, as the store functions expect it. */
export interface IdentityStore {
  /** The identity, or null if there is none yet. */
  load(): string | null;
  /** Keep a new identity. Never replaces an existing one. */
  save(identity: string): void;
}

export function memoryIdentityStore(identity: string | null = null): IdentityStore {
  let held = identity;
  return {
    load: () => held,
    save: (id) => {
      if (held) throw new CairnError('identity-exists', 'There is already a key; it was left alone.');
      held = id;
    },
  };
}

/** This person's key pair, making one if the store has none. */
export function ownKey(store: IdentityStore): { identity: string; recipient: string; created: boolean } {
  const existing = store.load();
  if (existing) return { identity: existing, recipient: recipientOf(existing), created: false };
  const pair = generateIdentity();
  store.save(pair.identity);
  return { ...pair, created: true };
}
