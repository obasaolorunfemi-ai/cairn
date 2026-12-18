// Telling a store put back from a person switching branch, with real git repositories.
import { execFileSync } from 'node:child_process';
import { readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { generateIdentity } from './age/keys.js';
import { memoryIdentityStore } from './identity.js';
import { membersHash } from './members.js';
import { acceptOlderStore, initStore, MEMBERS_FILE, openStore, readMembers, setSecret, STORE_FILE, type StoreContext } from './store.js';
import { tempDir } from './testkit.js';
import { approvalKey, FileTrustStore } from './trust.js';

const OLD = 'old-value-123456';
const NEW = 'new-value-123456';

const git = (dir: string, ...args: string[]): string =>
  execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@example.invalid', '-c', 'init.defaultBranch=main', ...args], { cwd: dir, stdio: ['ignore', 'pipe', 'ignore'] }).toString().trim();

const commit = (dir: string, message: string): void => {
  git(dir, 'add', '-A');
  git(dir, 'commit', '-q', '--allow-empty', '-m', message);
};

/** The same person in another folder or on another computer: same key, nothing remembered. */
function machine(dir: string, identity: string) {
  const warnings: string[] = [];
  const ctx: StoreContext = { dir, identity: memoryIdentityStore(identity), trust: new FileTrustStore(tempDir('trust'), approvalKey(identity)), warn: (m) => warnings.push(m) };
  return { ctx, warnings };
}

const approve = (ctx: StoreContext): void => ctx.trust.allow(join(ctx.dir, MEMBERS_FILE), membersHash(readMembers(ctx.dir)));
const value = (ctx: StoreContext): string | undefined => openStore(ctx).K;

/** main: OLD, then NEW. `old` is a branch left at OLD. */
function repo() {
  const dir = tempDir('hist');
  git(dir, 'init', '-q');
  const { identity } = generateIdentity();
  const me = machine(dir, identity);
  initStore(me.ctx, 'alice');
  setSecret(me.ctx, 'K', OLD);
  commit(dir, 'old');
  const oldStore = readFileSync(join(dir, STORE_FILE));
  git(dir, 'branch', 'old');
  setSecret(me.ctx, 'K', NEW);
  commit(dir, 'new');
  return { dir, identity, ...me, oldStore };
}

function clone(from: string, identity: string, ...args: string[]) {
  const dir = join(tempDir('clone'), 'c');
  git('/', 'clone', '-q', ...args, `file://${from}`, dir);
  const m = machine(dir, identity);
  approve(m.ctx);
  return { dir, ...m };
}

describe('switching branch', () => {
  it('to one with an older store works, and says so once', () => {
    const r = repo();
    git(r.dir, 'switch', '-q', 'old');
    expect(value(r.ctx)).toBe(OLD);
    expect(value(r.ctx)).toBe(OLD);
    expect(r.warnings).toHaveLength(1);
    expect(r.warnings[0]).toContain('older store');
    git(r.dir, 'switch', '-q', 'main');
    expect(value(r.ctx)).toBe(NEW);
    expect(r.warnings).toHaveLength(1);
  });

  it('does not lower the mark: an older store put back on main afterwards is still refused', () => {
    const r = repo();
    git(r.dir, 'switch', '-q', 'old');
    openStore(r.ctx);
    git(r.dir, 'switch', '-q', 'main');
    writeFileSync(join(r.dir, STORE_FILE), r.oldStore);
    commit(r.dir, 'sneak it back');
    expect(() => openStore(r.ctx)).toThrow(/not known to be the latest/);
  });
});

describe('an older store put back', () => {
  it('in a commit is refused in a fresh clone, which has used no store before', () => {
    const r = repo();
    writeFileSync(join(r.dir, STORE_FILE), r.oldStore);
    commit(r.dir, 'harmless looking change');
    for (let i = 0; i < 3; i++) commit(r.dir, 'more work');
    const c = clone(r.dir, r.identity);
    expect(() => openStore(c.ctx)).toThrow(/in this branch.s history/);
  });

  it('is refused when the history came through a merge', () => {
    const r = repo();
    git(r.dir, 'switch', '-q', 'old');
    commit(r.dir, 'other work');
    git(r.dir, 'merge', '-q', '-s', 'ours', '-m', 'merge', 'main'); // keeps the old store, with the new one in its history
    const c = clone(r.dir, r.identity, '--branch', 'old');
    expect(() => openStore(c.ctx)).toThrow(/in this branch.s history/);
  });

  it('is refused when the remote branch was rewritten to drop the newer one', () => {
    const r = repo();
    const c = clone(r.dir, r.identity);
    expect(value(c.ctx)).toBe(NEW);
    git(c.dir, 'branch', 'keeps-new'); // git can still reach it, which must not be enough
    git(r.dir, 'reset', '-q', '--hard', 'HEAD~1');
    git(c.dir, 'fetch', '-q');
    git(c.dir, 'reset', '-q', '--hard', 'origin/main');
    expect(() => openStore(c.ctx)).toThrow(/not known to be the latest/);
    // and the same through a new local branch that follows the remote one
    git(c.dir, 'switch', '-q', '-c', 'fresh', '--track', 'origin/main');
    expect(() => openStore(c.ctx)).toThrow(/not known to be the latest/);
  });

  it('is refused in the working folder, without a commit', () => {
    const r = repo();
    writeFileSync(join(r.dir, STORE_FILE), r.oldStore);
    expect(() => openStore(r.ctx)).toThrow(/not known to be the latest/);
  });

  it('can be accepted by a person, once, though the newer one stays in history', async () => {
    const r = repo();
    writeFileSync(join(r.dir, STORE_FILE), r.oldStore);
    commit(r.dir, 'deliberate revert');
    await acceptOlderStore(r.ctx, { confirm: async () => true });
    expect(value(r.ctx)).toBe(OLD);
    setSecret(r.ctx, 'OTHER', 'another-value');
    expect(value(r.ctx)).toBe(OLD);
  });

  it('is refused in a fresh clone of a history padded with more junk than can be read at once', () => {
    const r = repo();
    for (let i = 0; i < 40; i++) {
      writeFileSync(join(r.dir, STORE_FILE), Buffer.alloc(31 * 1024 * 1024, i + 1)); // tiny once git has packed it
      commit(r.dir, 'junk');
    }
    writeFileSync(join(r.dir, STORE_FILE), r.oldStore);
    commit(r.dir, 'sneak it back');
    const c = clone(r.dir, r.identity);
    expect(() => openStore(c.ctx)).toThrow(/not known to be the latest/);
  }, 120_000);

  it('cannot be told when the history is damaged, so a person is asked', async () => {
    const r = repo();
    const c = clone(r.dir, r.identity);
    git(c.dir, 'commit', '-q', '--allow-empty', '-m', 'on top');
    const parent = git(c.dir, 'rev-parse', 'HEAD~2');
    const loose = join(c.dir, '.git', 'objects', parent.slice(0, 2), parent.slice(2));
    const pack = join(c.dir, '.git', 'objects', 'pack');
    const moved = tempDir('pack');
    execFileSync('sh', ['-c', 'mv "$1"/* "$2" && for p in "$2"/*.pack; do git -C "$3" unpack-objects -q < "$p"; done', 'sh', pack, moved, c.dir], { stdio: 'ignore' });
    rmSync(loose, { force: true });
    expect(() => openStore(c.ctx)).toThrow(/history could not be read in full/);
    await acceptOlderStore(c.ctx, { confirm: async () => true });
    expect(value(c.ctx)).toBe(NEW);
  });

  it('limit: a clone of a history rewritten before you first saw it looks complete', () => {
    const r = repo();
    git(r.dir, 'reset', '-q', '--hard', 'HEAD~1');
    expect(value(clone(r.dir, r.identity, '--single-branch').ctx)).toBe(OLD);
  });
});

it('works in a subfolder, and where git settings would start programs', () => {
  const dir = tempDir('hist');
  git(dir, 'init', '-q');
  const sub = join(dir, 'app');
  execFileSync('mkdir', [sub]);
  const { ctx } = machine(sub, generateIdentity().identity);
  initStore(ctx, 'alice');
  commit(dir, 'a');
  const first = readFileSync(join(sub, STORE_FILE));
  setSecret(ctx, 'K', NEW);
  commit(dir, 'b');
  for (const k of ['core.fsmonitor', 'core.pager', 'gpg.program', 'core.sshCommand', 'diff.external']) git(dir, 'config', k, `touch ${join(dir, 'RAN')}; false`);
  git(dir, 'config', 'log.showSignature', 'true');
  writeFileSync(join(sub, STORE_FILE), first);
  expect(() => openStore(ctx)).toThrow(/in this branch.s history/);
  expect(execFileSync('ls', [dir]).toString()).not.toContain('RAN');
});
