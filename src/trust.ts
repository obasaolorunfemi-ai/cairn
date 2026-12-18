import { createHmac, hkdfSync, timingSafeEqual } from 'node:crypto';
import { chmodSync, existsSync, mkdirSync, readFileSync, realpathSync, renameSync, statSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';

export interface TrustStore {
  /** True only if this exact manifest content was approved by a person for this path. */
  isTrusted(manifestPath: string, hash: string): boolean;
  allow(manifestPath: string, hash: string): void;
  revoke(manifestPath: string): void;
  /**
   * What is remembered of the store at this path. Null if none has been used here, 'edited' if the record is not one
   * this trust store wrote. Without these two methods, only git history shows an older store being put back.
   */
  storeRecord?(storePath: string): StoreRecord | 'edited' | null;
  saveStoreRecord?(storePath: string, record: StoreRecord): void;
}

export interface StoreRecord {
  /** When the newest store used here was saved, in milliseconds, and its SHA-256. */
  newest: number;
  newestDigest: string;
  /** The SHA-256 of the one in use. On a branch with an older store, followed by that branch and commit. */
  using: string;
}

interface Entry {
  hash: string;
  approvedAt: string;
  mac?: string;
}

/** The key that signs approvals. Derived from the private key, so approving needs the passphrase. */
export function approvalKey(identity: string): Buffer {
  return Buffer.from(hkdfSync('sha256', identity, '', 'cairn/approval/v1', 32));
}

export function trustHome(env: NodeJS.ProcessEnv = process.env): string {
  if (env.CAIRN_HOME) return env.CAIRN_HOME;
  if (env.XDG_CONFIG_HOME) return join(env.XDG_CONFIG_HOME, 'cairn');
  return join(homedir(), '.config', 'cairn');
}

/**
 * Remembers which manifests a person approved, by content hash. A manifest inside a repository is attacker-reachable
 * (a pull request can change it), so it is untrusted until approved here, and approval lapses the moment it changes.
 * The file holds hashes only, never values.
 *
 * Give it an approvalKey and each record is signed: a program that can edit the file still cannot approve anything.
 * Without a key, anything that can write the file can approve; the command line always uses a key.
 */
export class FileTrustStore implements TrustStore {
  private readonly file: string;
  constructor(
    private readonly home: string = trustHome(),
    private readonly key?: Buffer,
  ) {
    this.file = join(home, 'trust.json');
  }

  private mac(path: string, hash: string, approvedAt: string): Buffer {
    return createHmac('sha256', this.key as Buffer).update(JSON.stringify([path, hash, approvedAt])).digest();
  }

  private read(): Record<string, Entry> | null {
    if (!existsSync(this.file)) return {};
    try {
      // A trust file another account can write is not a record of what this person approved.
      if (statSync(this.file).mode & 0o022) return null;
      const data = JSON.parse(readFileSync(this.file, 'utf8')) as unknown;
      if (typeof data !== 'object' || data === null || Array.isArray(data)) return null;
      return data as Record<string, Entry>;
    } catch {
      return null;
    }
  }

  private pathKey(manifestPath: string): string {
    return realpathSync(manifestPath);
  }

  isTrusted(manifestPath: string, hash: string): boolean {
    const all = this.read();
    if (!all) return false;
    try {
      const path = this.pathKey(manifestPath);
      const entry = all[path];
      if (entry?.hash !== hash) return false;
      if (!this.key) return true;
      const given = Buffer.from(String(entry.mac ?? ''), 'hex');
      const expected = this.mac(path, hash, entry.approvedAt);
      return given.length === expected.length && timingSafeEqual(given, expected);
    } catch {
      return false;
    }
  }

  private write(all: Record<string, Entry>): void {
    mkdirSync(this.home, { recursive: true, mode: 0o700 });
    const tmp = `${this.file}.${process.pid}.tmp`;
    writeFileSync(tmp, JSON.stringify(all, null, 2) + '\n', { mode: 0o600 });
    chmodSync(tmp, 0o600);
    renameSync(tmp, this.file);
  }

  private recordMac(path: string, r: StoreRecord): string {
    // The leading word keeps this from ever passing as an approval, whose signed list starts with a path.
    return this.key ? createHmac('sha256', this.key).update(JSON.stringify(['store', path, r.newest, r.newestDigest, r.using])).digest('hex') : '';
  }

  storeRecord(storePath: string): StoreRecord | 'edited' | null {
    const path = this.pathKey(storePath);
    const all = this.read() as Record<string, unknown> | null;
    const entry = all?.[`store:${path}`] as (Partial<StoreRecord> & { mac?: unknown }) | null | undefined;
    if (entry === undefined) return this.olderRecord(path, all?.[`seen:${path}`]);
    if (typeof entry?.newest !== 'number' || typeof entry.newestDigest !== 'string' || typeof entry.using !== 'string') return 'edited';
    const record = { newest: entry.newest, newestDigest: entry.newestDigest, using: entry.using };
    return !this.key || entry.mac === this.recordMac(path, record) ? record : 'edited';
  }

  /** The record 0.2.0 wrote: only when the newest was saved. */
  private olderRecord(path: string, entry: unknown): StoreRecord | 'edited' | null {
    if (entry === undefined) return null;
    const { savedAt, mac } = (entry ?? {}) as { savedAt?: unknown; mac?: unknown };
    const expected = this.key ? createHmac('sha256', this.key).update(JSON.stringify(['seen', path, savedAt])).digest('hex') : mac;
    return typeof savedAt === 'number' && mac === expected ? { newest: savedAt, newestDigest: '', using: '' } : 'edited';
  }

  saveStoreRecord(storePath: string, record: StoreRecord): void {
    const all = (this.read() ?? {}) as Record<string, unknown>;
    const path = this.pathKey(storePath);
    delete all[`seen:${path}`];
    all[`store:${path}`] = { ...record, mac: this.recordMac(path, record) };
    this.write(all as Record<string, Entry>);
  }

  allow(manifestPath: string, hash: string): void {
    const all = this.read() ?? {};
    const path = this.pathKey(manifestPath);
    const approvedAt = new Date().toISOString();
    all[path] = { hash, approvedAt, ...(this.key ? { mac: this.mac(path, hash, approvedAt).toString('hex') } : {}) };
    this.write(all);
  }

  revoke(manifestPath: string): void {
    const all = this.read() ?? {};
    delete all[this.pathKey(manifestPath)];
    this.write(all);
  }
}
