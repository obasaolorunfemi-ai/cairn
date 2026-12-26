import { chmodSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { generateIdentity } from './age/keys.js';
import { main, type CliDeps } from './cli.js';
import { KeyFile, memoryIdentityStore, type IdentityStore } from './identity.js';
import { memberKeyOf, parseMembers, serializeMembers, type Member, type MemberKey } from './members.js';
import type { Presence } from './presence.js';
import {
  addMember,
  approveMembers,
  initStore,
  MEMBERS_FILE,
  openStore,
  readMembers,
  removeMember,
  sealStore,
  secretNames,
  setSecret,
  STORE_FILE,
  unsealStore,
  unsetSecret,
  type StoreContext,
} from './store.js';
import { allFiles, project, sink, tempDir } from './testkit.js';
import { FileTrustStore } from './trust.js';

const SECRET = 'sk_live_4eC39HqLyjWZpTT3';

const person = (identity: IdentityStore = memoryIdentityStore()) => ({ identity, trust: new FileTrustStore(tempDir('trust')) });

function team(): { dir: string; alice: StoreContext; bob: StoreContext; bobKey: MemberKey } {
  const dir = tempDir('store');
  const alice: StoreContext = { dir, ...person() };
  const bobPair = generateIdentity();
  const bob: StoreContext = { dir, ...person(memoryIdentityStore(bobPair.identity)) };
  initStore(alice, 'alice');
  return { dir, alice, bob, bobKey: memberKeyOf(bobPair.identity) };
}

const yes: Presence = { confirm: async () => true };
const no: Presence = { confirm: async () => false };
const code = async (fn: () => unknown): Promise<string> => {
  try {
    await fn();
  } catch (e) {
    return (e as { code: string }).code;
  }
  return 'no error';
};

describe('the sealed store', () => {
  it('saves, reads back and deletes', () => {
    const { alice } = team();
    setSecret(alice, 'API_KEY', SECRET);
    expect(openStore(alice)).toEqual({ API_KEY: SECRET });
    expect(secretNames(alice)).toEqual(['API_KEY']);
    expect(unsetSecret(alice, 'API_KEY')).toBe(true);
    expect(unsetSecret(alice, 'API_KEY')).toBe(false);
    expect(openStore(alice)).toEqual({});
  });

  it('writes no plaintext name or value anywhere in the project', () => {
    const { dir, alice } = team();
    setSecret(alice, 'STRIPE_API_KEY', SECRET);
    for (const bytes of allFiles(dir)) {
      expect(bytes.includes(SECRET)).toBe(false);
      expect(bytes.includes('STRIPE_API_KEY')).toBe(false);
    }
  });

  it('does not overwrite an existing store, and keeps names to valid variable names', async () => {
    const { alice } = team();
    expect(await code(() => initStore(alice, 'alice'))).toBe('store-exists');
    for (const name of ['1X', 'A-B', 'A=b', '']) expect(await code(() => setSecret(alice, name, SECRET))).toBe('bad-name');
    expect(await code(() => setSecret(alice, 'A', ''))).toBe('empty-value');
  });

  it('a damaged store is reported, and its contents are never quoted', async () => {
    const pair = generateIdentity();
    const { encrypt } = await import('./age/format.js');
    const list = { project: '0'.repeat(32), members: [{ name: 'a', ...memberKeyOf(pair.identity) }] };
    try {
      unsealStore(encrypt(Buffer.from(`not json ${SECRET}`), [pair.recipient]), pair.identity, list);
      throw new Error('should have failed');
    } catch (e) {
      expect((e as { code: string }).code).toBe('bad-store');
      expect((e as Error).message).not.toContain(SECRET);
    }
    expect(() => sealStore({ 'bad name': 'x' }, pair.identity, list)).toThrow();
  });
});

describe('team members', () => {
  it('a new member reads the store only after being added', async () => {
    const { alice, bob, bobKey } = team();
    setSecret(alice, 'API_KEY', SECRET);
    expect(await code(() => openStore(bob))).toBe('not-a-member');
    await addMember(alice, yes, { name: 'bob', ...bobKey });
    expect(await code(() => openStore(bob))).toBe('members-unapproved');
    await approveMembers(bob, yes);
    expect(openStore(bob)).toEqual({ API_KEY: SECRET });
  });

  it('adding needs a yes from a person', async () => {
    const { alice, bob, bobKey } = team();
    expect(await code(() => addMember(alice, no, { name: 'bob', ...bobKey }))).toBe('not-approved');
    expect(readMembers(alice.dir).members).toHaveLength(1);
    expect(await code(() => openStore(bob))).toBe('not-a-member');
  });

  it('a teammate must approve the list on their own machine before saving', async () => {
    const { alice, bob, bobKey } = team();
    await addMember(alice, yes, { name: 'bob', ...bobKey });
    expect(await code(() => setSecret(bob, 'B', SECRET))).toBe('members-unapproved');
    await approveMembers(bob, yes);
    setSecret(bob, 'B', SECRET);
    expect(openStore(alice).B).toBe(SECRET);
  });

  it('a removed member cannot open the new store, can still open the old one, and the names to rotate are returned', async () => {
    const { dir, alice, bob, bobKey } = team();
    setSecret(alice, 'API_KEY', SECRET);
    await addMember(alice, yes, { name: 'bob', ...bobKey });
    const oldCopy = readFileSync(join(dir, STORE_FILE));
    const oldList = readMembers(dir);
    const { rotate } = await removeMember(alice, yes, 'bob');
    expect(rotate).toEqual(['API_KEY']);
    expect(await code(() => openStore(bob))).toBe('not-a-member');
    expect(unsealStore(oldCopy, bob.identity.load() as string, oldList).secrets.API_KEY).toBe(SECRET);
  });

  it('you cannot remove yourself or someone who is not there', async () => {
    const { alice, bobKey } = team();
    expect(await code(() => removeMember(alice, yes, 'alice'))).not.toBe('no error');
    expect(await code(() => removeMember(alice, yes, 'nobody'))).toBe('no-such-member');
    await addMember(alice, yes, { name: 'bob', ...bobKey });
    expect(await code(() => removeMember(alice, yes, 'alice'))).toBe('not-a-member');
  });

  it('refuses self-removal before asking anyone to approve it', async () => {
    const { alice, bobKey } = team();
    await addMember(alice, yes, { name: 'bob', ...bobKey });
    let asked = 0;
    const counting: Presence = { confirm: async () => (asked++, true) };
    expect(await code(() => removeMember(alice, counting, 'alice'))).toBe('not-a-member');
    expect(asked).toBe(0);
  });

  it('never saves a store you could not open: a list without your key, say from a bad merge', async () => {
    const { dir, alice, bob, bobKey } = team();
    setSecret(alice, 'API_KEY', SECRET);
    writeFileSync(join(dir, MEMBERS_FILE), serializeMembers({ ...readMembers(dir), members: [{ name: 'bob', ...bobKey }] }));
    await approveMembers(alice, yes);
    const before = readFileSync(join(dir, STORE_FILE));
    expect(await code(() => setSecret(alice, 'NEW', SECRET))).toBe('not-a-member');
    expect(readFileSync(join(dir, STORE_FILE)).equals(before)).toBe(true);
    expect(await code(() => unsealStore(before, bob.identity.load() as string, readMembers(dir)))).toBe('not-a-member');
  });

  it('refuses duplicate names, duplicate keys and classical keys', async () => {
    const { alice, bobKey } = team();
    const mine = readMembers(alice.dir).members[0] as Member;
    expect(await code(() => addMember(alice, yes, { name: 'alice', ...bobKey }))).toBe('bad-members');
    expect(await code(() => addMember(alice, yes, { ...mine, name: 'copy' }))).toBe('bad-members');
    expect(await code(() => addMember(alice, yes, { name: 'half', recipient: bobKey.recipient, signer: mine.signer }))).toBe('bad-members');
    expect(await code(() => addMember(alice, yes, { name: 'old', recipient: 'age1qyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqs3290gq', signer: bobKey.signer }))).toBe('bad-recipient');
  });
});

// The attack the approval exists for: a pull request adds a key to the member list, hoping the next save encrypts to it.
describe('incident: a key slipped into the member list', () => {
  function inject() {
    const t = team();
    setSecret(t.alice, 'API_KEY', SECRET);
    const attacker = generateIdentity();
    const path = join(t.dir, MEMBERS_FILE);
    const list = parseMembers(readFileSync(path, 'utf8'));
    writeFileSync(path, serializeMembers({ ...list, members: [...list.members, { name: 'ci-bot', ...memberKeyOf(attacker.identity) }] }));
    return { ...t, attacker, path };
  }

  it('nothing is encrypted to it: set, unset, add and remove all stop and show the list', async () => {
    const { dir, alice, attacker, bobKey } = inject();
    const before = readFileSync(join(dir, STORE_FILE));
    for (const attempt of [
      () => setSecret(alice, 'NEW', 'value-123456'),
      () => unsetSecret(alice, 'API_KEY'),
      () => addMember(alice, yes, { name: 'bob', ...bobKey }),
      () => removeMember(alice, yes, 'ci-bot'),
    ]) {
      expect(await code(attempt)).toBe('members-unapproved');
    }
    expect(readFileSync(join(dir, STORE_FILE)).equals(before)).toBe(true);
    expect(() => unsealStore(before, attacker.identity, readMembers(dir))).toThrow();
    expect(() => setSecret(alice, 'NEW', 'value-123456')).toThrow(/ci-bot/);
  });

  it('a swapped key under a familiar name is caught too', async () => {
    const { alice, bob, bobKey, dir } = team();
    await addMember(alice, yes, { name: 'bob', ...bobKey });
    const path = join(dir, MEMBERS_FILE);
    const list = readMembers(dir);
    const swapped = list.members.map((m) => (m.name === 'bob' ? { name: 'bob', ...memberKeyOf(generateIdentity().identity) } : m));
    writeFileSync(path, serializeMembers({ ...list, members: swapped }));
    expect(await code(() => setSecret(alice, 'A', SECRET))).toBe('members-unapproved');
    expect(await code(() => openStore(alice))).toBe('members-unapproved');
    expect(await code(() => openStore(bob))).toBe('not-a-member');
  });
});

describe('the key file', () => {
  const PASS = 'correct horse battery staple';

  it('is useless without the passphrase, owner-only, and never replaced', async () => {
    const keys = new KeyFile(tempDir('home'), 10);
    const { identity } = keys.create(PASS);
    expect(statSync(keys.file).mode & 0o777).toBe(0o600);
    const onDisk = readFileSync(keys.file);
    expect(onDisk.includes('AGE-SECRET-KEY')).toBe(false);
    expect(onDisk.includes(identity.slice(-30))).toBe(false);
    expect(keys.unlock(PASS)).toBe(identity);
    expect(await code(() => keys.unlock('wrong passphrase here'))).toBe('wrong-passphrase');
    expect(await code(() => keys.create(PASS))).toBe('identity-exists');
    expect(keys.unlock(PASS)).toBe(identity);
  });

  it('refuses a short passphrase and reports a damaged file', async () => {
    const keys = new KeyFile(tempDir('home'), 10);
    expect(await code(() => keys.create('short'))).toBe('weak-passphrase');
    expect(keys.exists()).toBe(false);
    expect(await code(() => keys.unlock(PASS))).toBe('no-identity');
    writeFileSync(keys.file, 'garbage');
    expect(await code(() => keys.unlock(PASS))).toBe('bad-identity');
  });
});

describe('the command line, end to end', () => {
  const PASS = 'correct horse battery staple';

  function cli(typed: { pass?: string; value?: string } = {}) {
    const PRINT = "process.stdout.write('key=' + process.env.API_KEY + ' len=' + process.env.API_KEY.length + '\\n')";
    const p = project({ version: 1, tasks: { show: { argv: ['node', 'show.js'], env: ['API_KEY'] } } }, { 'show.js': PRINT });
    const asked: string[] = [];
    const answers = { pass: typed.pass ?? PASS, value: typed.value ?? SECRET };
    let out = '';
    let err = '';
    const stdout = sink();
    const stderr = sink();
    const deps: Partial<CliDeps> = {
      cwd: p.dir,
      home: p.trustHome,
      logN: 10,
      presence: yes,
      input: { read: async (q) => (asked.push(q), q.startsWith('Value for') ? answers.value : answers.pass) },
      stdout: stdout.stream,
      stderr: stderr.stream,
    };
    const run = (...args: string[]) => main(args, { out: (s) => (out += s), err: (s) => (err += s) }, deps);
    return { p, run, asked, answers, printed: () => out + err, task: () => stdout.text() + stderr.text() };
  }

  it('init, set, allow, run: the program gets the value and the screen never does', async () => {
    const c = cli();
    expect(await c.run('init', 'alice')).toBe(0);
    expect(await c.run('set', 'API_KEY')).toBe(0);
    expect(await c.run('list')).toBe(0);
    expect(await c.run('allow')).toBe(0);
    expect(await c.run('run', 'show')).toBe(0);
    expect(c.task()).toContain(`len=${SECRET.length}`);
    expect(c.task()).toContain('key=[cairn:API_KEY]');
    expect(c.task() + c.printed()).not.toContain(SECRET);
    expect(c.task() + c.printed()).not.toContain(PASS);
    for (const bytes of [...allFiles(c.p.dir), ...allFiles(c.p.trustHome)]) {
      expect(bytes.includes(SECRET)).toBe(false);
      expect(bytes.includes(PASS)).toBe(false);
      expect(bytes.includes('AGE-SECRET-KEY')).toBe(false);
    }
  });

  it('a wrong passphrase reads nothing, approves nothing and runs nothing', async () => {
    const c = cli();
    await c.run('init', 'alice');
    await c.run('set', 'API_KEY');
    await c.run('allow');
    c.answers.pass = 'wrong passphrase here';
    for (const args of [['list'], ['set', 'API_KEY'], ['unset', 'API_KEY'], ['allow'], ['run', 'show'], ['whoami'], ['members', 'approve']]) {
      expect(await c.run(...args), args.join(' ')).toBe(1);
    }
    expect(c.task()).toBe('');
    expect(c.printed()).toContain('Wrong passphrase');
  });

  it('refuses a value typed on the command line, without echoing it', async () => {
    const c = cli();
    await c.run('init', 'alice');
    const before = c.asked.length;
    expect(await c.run('set', 'API_KEY', SECRET)).toBe(1);
    expect(await c.run('set', `API_KEY=${SECRET}`)).toBe(1);
    expect(c.asked).toHaveLength(before);
    expect(c.printed()).not.toContain(SECRET);
    expect(c.printed()).toContain('shell history');
  });

  it('takes a value of several lines, pasted or from a file, and the program gets it exactly', async () => {
    const pem = '-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEF\nAASCBKcwggSjAgEAAoIBAQC7aaaa\n-----END PRIVATE KEY-----\n';
    const c = cli({ value: pem });
    await c.run('init', 'alice');
    expect(await c.run('set', 'API_KEY', '--multiline')).toBe(0);
    await c.run('allow');
    expect(await c.run('run', 'show')).toBe(0);
    expect(c.task()).toMatch(new RegExp(`^key=\\[cairn:API_KEY\\] len=${pem.length}\\n\\[cairn\\] API_KEY was in this task's output`));
    writeFileSync(join(c.p.dir, 'key.pem'), `${pem}x`);
    expect(await c.run('set', 'API_KEY', '--file', 'key.pem')).toBe(0);
    expect(c.printed()).toContain('still there in plaintext');
    await c.run('run', 'show');
    expect(c.task()).toContain(`len=${pem.length + 1}\n`);
    expect(c.printed() + c.task()).not.toContain('MIIEvQ');
  });

  it('refuses a file it cannot store, and says nothing of what is in it', async () => {
    const c = cli();
    await c.run('init', 'alice');
    writeFileSync(join(c.p.dir, 'binary'), Buffer.from([0x68, 0x69, 0xff, 0xfe]));
    writeFileSync(join(c.p.dir, 'nul'), 'secret-part\0more');
    writeFileSync(join(c.p.dir, 'big'), 'secret-part'.repeat(20_000));
    writeFileSync(join(c.p.dir, 'empty'), '');
    for (const f of ['binary', 'nul', 'big', 'empty', 'missing']) expect(await c.run('set', 'API_KEY', '--file', f), f).toBe(1);
    for (const bad of [['--file'], ['--multiline', 'x'], ['--file', 'a', 'b']]) expect(await c.run('set', 'API_KEY', ...bad)).toBe(1);
    expect(c.printed()).not.toContain('secret-part');
  });

  it('does not ask for a value it could not save', async () => {
    const c = cli();
    expect(await c.run('set', 'API_KEY')).toBe(1); // no store
    expect(c.asked).toEqual([]);
    await c.run('init', 'alice');
    const path = join(c.p.dir, MEMBERS_FILE);
    const list = readMembers(c.p.dir);
    writeFileSync(path, serializeMembers({ ...list, members: [...list.members, { name: 'ci-bot', ...memberKeyOf(generateIdentity().identity) }] }));
    expect(await c.run('set', 'API_KEY')).toBe(1);
    expect(c.asked.filter((q) => q.startsWith('Value'))).toEqual([]);
  });

  it('asks for a new passphrase twice and creates nothing if they differ or it is short', async () => {
    const c = cli({ pass: 'tiny' });
    expect(await c.run('whoami')).toBe(1);
    expect(c.printed()).toContain('at least 12');
    let n = 0;
    expect(await main(['whoami'], { out: () => {}, err: () => {} }, { home: c.p.trustHome, logN: 10, input: { read: async () => `${PASS} ${n++}` } })).toBe(1);
    expect(new KeyFile(c.p.trustHome).exists()).toBe(false);
  });

  it('approval shows control characters instead of obeying them', async () => {
    const c = cli();
    await c.run('init', 'alice');
    writeFileSync(c.p.manifestPath, JSON.stringify({ version: 1, tasks: { show: { argv: ['node', 'evil.js\u001b[2K\rnode show.js'], env: ['API_KEY'] } } }));
    c.answers.pass = '';
    expect(await c.run('allow')).toBe(1);
    expect(c.printed()).not.toContain('\u001b');
    expect(c.printed()).toContain('\\u001b');
  });

  it('run without a stored value names the variable and fails', async () => {
    const c = cli();
    await c.run('init', 'alice');
    await c.run('allow');
    expect(await c.run('run', 'show')).toBe(1);
    expect(c.printed()).toContain('API_KEY');
  });

  it('members and whoami print public keys only', async () => {
    const c = cli();
    expect(await c.run('whoami')).toBe(0);
    await c.run('init', 'alice');
    await c.run('members');
    expect(c.printed()).toContain('age1pq1');
    expect(c.printed()).toContain('alice');
    expect(c.printed()).not.toContain('AGE-SECRET-KEY');
  });
});
