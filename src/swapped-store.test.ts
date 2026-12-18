// The attack signing exists for. age encrypts but does not sign, and the members' public keys are in the repository, so
// anyone who can write to it can make a store the team's keys will open. Each case here is such a store.
import { createHash } from 'node:crypto';
import { copyFileSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { decrypt, encrypt } from './age/format.js';
import { generateIdentity } from './age/keys.js';
import { runViaAgent, serveAgent } from './agent.js';
import { main, type CliDeps } from './cli.js';
import { KeyFile, memoryIdentityStore } from './identity.js';
import { loadManifest } from './manifest.js';
import { formatMemberKey, keyFingerprint, memberKeyOf, membersHash, parseMemberKey, serializeMembers, type MemberList } from './members.js';
import type { Presence } from './presence.js';
import { signingPublicKeys, signMessage } from './signing.js';
import { acceptOlderStore, addMember, initStore, inspectStore, MEMBERS_FILE, openStore, readMembers, removeMember, setSecret, STORE_FILE, type StoreContext } from './store.js';
import { project, sink, tempDir } from './testkit.js';
import { approvalKey, FileTrustStore } from './trust.js';

const REAL = 'sk_live_4eC39HqLyjWZpTT3';
const PLANTED = 'sk_live_PLANTEDbyMallory99';
const yes: Presence = { confirm: async () => true };

function person(dir: string, identity = generateIdentity().identity) {
  const home = tempDir('trust');
  const ctx: StoreContext = { dir, identity: memoryIdentityStore(identity), trust: new FileTrustStore(home, approvalKey(identity)) };
  return { identity, ctx, home };
}

function setup() {
  const dir = tempDir('swap');
  const alice = person(dir);
  initStore(alice.ctx, 'alice');
  setSecret(alice.ctx, 'API_KEY', REAL);
  const mallory = generateIdentity().identity;
  return { dir, alice, mallory, list: readMembers(dir) };
}

interface Forgery {
  /** Whose public keys the store claims. */
  claims: string;
  /** Who actually makes each of the two signatures. */
  ed?: string;
  mldsa?: string;
  project: string;
  body?: string;
}

/** A store built by hand, encrypted to the real members. */
function forge(dir: string, list: MemberList, f: Forgery): void {
  const body = f.body ?? JSON.stringify({ project: f.project, savedAt: new Date().toISOString(), secrets: { API_KEY: PLANTED } });
  const message = Buffer.from(`cairn/store/v1\0${body}`);
  const file = {
    version: 2,
    body,
    signer: signingPublicKeys(f.claims).toString('base64'),
    sig: {
      ed: signMessage(f.ed ?? f.claims, message).ed.toString('base64'),
      mldsa: signMessage(f.mldsa ?? f.claims, message).mldsa.toString('base64'),
    },
  };
  put(dir, list, JSON.stringify(file));
}

const put = (dir: string, list: MemberList, plain: string): void =>
  writeFileSync(join(dir, STORE_FILE), encrypt(Buffer.from(plain), list.members.map((m) => m.recipient)));

function refusal(ctx: StoreContext): string {
  try {
    openStore(ctx);
  } catch (e) {
    expect((e as Error).message).not.toContain(PLANTED);
    return (e as { code: string }).code;
  }
  return 'opened';
}

describe('a replaced store is refused', () => {
  it('(the forger used here makes stores that are accepted when a member signs)', () => {
    const { dir, alice, list } = setup();
    forge(dir, list, { claims: alice.identity, project: list.project });
    expect(openStore(alice.ctx)).toEqual({ API_KEY: PLANTED });
  });

  it('with no signature', () => {
    const { dir, alice, list } = setup();
    for (const plain of [{ version: 1, secrets: { API_KEY: PLANTED } }, { version: 2, secrets: { API_KEY: PLANTED } }]) {
      put(dir, list, JSON.stringify(plain));
      expect(refusal(alice.ctx)).toBe('unsigned-store');
    }
  });

  it('in a format this version does not know, even with good signatures', () => {
    const { dir, alice, list } = setup();
    const genuine = JSON.parse(decrypt(readFileSync(join(dir, STORE_FILE)), [alice.identity]).toString()) as object;
    put(dir, list, JSON.stringify({ ...genuine, version: 3 }));
    expect(refusal(alice.ctx)).toBe('unsigned-store');
  });

  it('after the project id in the list is changed to match it, until a person approves that', () => {
    const { dir, alice, list } = setup();
    writeFileSync(join(dir, MEMBERS_FILE), serializeMembers({ ...list, project: 'f'.repeat(32) }));
    expect(refusal(alice.ctx)).toBe('members-unapproved');
  });

  it('signed by an outsider', () => {
    const { dir, alice, mallory, list } = setup();
    forge(dir, list, { claims: mallory, project: list.project });
    expect(refusal(alice.ctx)).toBe('unknown-signer');
  });

  it("in a member's name with an outsider's signatures, either one or both", () => {
    const { dir, alice, mallory, list } = setup();
    for (const who of [{ ed: mallory, mldsa: mallory }, { ed: mallory }, { mldsa: mallory }]) {
      forge(dir, list, { claims: alice.identity, project: list.project, ...who });
      expect(refusal(alice.ctx), JSON.stringify(Object.keys(who))).toBe('bad-signature');
    }
  });

  it("with a member's signature moved onto changed values", () => {
    const { dir, alice, list } = setup();
    const genuine = JSON.parse(decrypt(readFileSync(join(dir, STORE_FILE)), [alice.identity]).toString()) as { body: string };
    put(dir, list, JSON.stringify({ ...genuine, body: genuine.body.replace(REAL, PLANTED) }));
    expect(refusal(alice.ctx)).toBe('bad-signature');
  });

  it('copied from another project, even one saved by the same person', () => {
    const { dir, alice } = setup();
    const other = tempDir('other');
    const there = person(other, alice.identity);
    initStore(there.ctx, 'alice');
    setSecret(there.ctx, 'API_KEY', PLANTED);
    copyFileSync(join(other, STORE_FILE), join(dir, STORE_FILE));
    expect(refusal(alice.ctx)).toBe('wrong-project');
  });

  it('saved by someone since removed', async () => {
    const { dir, alice } = setup();
    const bob = person(dir);
    await addMember(alice.ctx, yes, { name: 'bob', ...memberKeyOf(bob.identity) });
    const before = readMembers(dir);
    await removeMember(alice.ctx, yes, 'bob');
    forge(dir, readMembers(dir), { claims: bob.identity, project: before.project });
    expect(refusal(alice.ctx)).toBe('unknown-signer');
  });

  it('by someone who also adds their key to the list, until a person approves that', () => {
    const { dir, alice, mallory, list } = setup();
    const next = { ...list, members: [...list.members, { name: 'ci-bot', ...memberKeyOf(mallory) }] };
    writeFileSync(join(dir, MEMBERS_FILE), serializeMembers(next));
    forge(dir, next, { claims: mallory, project: list.project });
    expect(refusal(alice.ctx)).toBe('members-unapproved');
  });

  it('signed properly but not a store: reported without quoting it', () => {
    const { dir, alice, list } = setup();
    for (const body of [`junk ${PLANTED}`, JSON.stringify({ project: list.project, savedAt: '\u001b[2J', secrets: {} }), JSON.stringify({ project: list.project, savedAt: new Date().toISOString(), secrets: { A: 1 } })]) {
      forge(dir, list, { claims: alice.identity, project: list.project, body });
      expect(refusal(alice.ctx)).toBe('bad-store');
    }
  });

  it('says who last saved it', () => {
    const { alice } = setup();
    expect(inspectStore(alice.ctx).savedBy).toBe('alice');
  });
});

describe('member keys', () => {
  const mine = memberKeyOf(generateIdentity().identity);
  const theirs = memberKeyOf(generateIdentity().identity);

  it('the fingerprint people compare covers both keys', () => {
    expect(keyFingerprint({ ...mine, signer: theirs.signer })).not.toBe(keyFingerprint(mine));
    expect(keyFingerprint({ ...mine, recipient: theirs.recipient })).not.toBe(keyFingerprint(mine));
  });

  it('only a whole key, and nothing after it, is accepted', () => {
    expect(parseMemberKey(`  ${formatMemberKey(mine)}\n`)).toEqual(mine);
    for (const text of [mine.recipient, `${formatMemberKey(mine)}:x`, formatMemberKey(mine).slice(0, -1)]) {
      expect(() => parseMemberKey(text)).toThrow(/whole member key/);
    }
  });
});

describe('an older store put back', () => {
  const NEW = 'rotated-value-123456';
  function rolledBack() {
    const s = setup();
    const file = join(s.dir, STORE_FILE);
    const old = readFileSync(file);
    setSecret(s.alice.ctx, 'API_KEY', NEW);
    const latest = readFileSync(file);
    writeFileSync(file, old);
    return { ...s, file, old, latest };
  }

  it('is refused for reading and for saving over, and the newest still opens', async () => {
    const s = rolledBack();
    expect(refusal(s.alice.ctx)).toBe('older-store');
    expect(() => setSecret(s.alice.ctx, 'OTHER', 'some-other-value')).toThrow(/older/);
    await expect(addMember(s.alice.ctx, yes, { name: 'bob', ...memberKeyOf(generateIdentity().identity) })).rejects.toMatchObject({ code: 'older-store' });
    expect(readFileSync(s.file)).toEqual(s.old);
    writeFileSync(s.file, s.latest);
    expect(openStore(s.alice.ctx)).toEqual({ API_KEY: NEW });
  });

  it('is noticed by someone who only ever read the newer one', () => {
    const s = setup();
    const reader = { ...s.alice.ctx, trust: new FileTrustStore(tempDir('trust'), approvalKey(s.alice.identity)) };
    const old = readFileSync(join(s.dir, STORE_FILE));
    setSecret(s.alice.ctx, 'API_KEY', NEW);
    reader.trust.allow(join(s.dir, MEMBERS_FILE), membersHash(readMembers(s.dir)));
    openStore(reader);
    writeFileSync(join(s.dir, STORE_FILE), old);
    expect(refusal(reader)).toBe('older-store');
  });

  it('is used once a person accepts it, and going back again asks again', async () => {
    const s = rolledBack();
    await expect(acceptOlderStore(s.alice.ctx, { confirm: async () => false })).rejects.toMatchObject({ code: 'not-approved' });
    expect(refusal(s.alice.ctx)).toBe('older-store');
    let shown = '';
    await acceptOlderStore(s.alice.ctx, { confirm: async (q) => ((shown = q), true) });
    expect(shown).toContain('API_KEY');
    expect(shown).not.toContain(REAL);
    expect(openStore(s.alice.ctx)).toEqual({ API_KEY: REAL });
    writeFileSync(s.file, s.latest);
    expect(openStore(s.alice.ctx)).toEqual({ API_KEY: NEW });
    writeFileSync(s.file, s.old);
    expect(refusal(s.alice.ctx)).toBe('older-store');
  });

  it('cannot be let in by editing the record, which is signed', () => {
    const s = rolledBack();
    const file = join(s.alice.home, 'trust.json');
    const records = JSON.parse(readFileSync(file, 'utf8')) as Record<string, object>;
    const key = Object.keys(records).find((k) => k.startsWith('store:'))!;
    const using = createHash('sha256').update(s.old).digest('hex');
    for (const forged of [{ ...records[key], newest: 0 }, { ...records[key], using }, { newest: 0, newestDigest: using, using }, {}, null]) {
      writeFileSync(file, JSON.stringify({ ...records, [key]: forged }));
      expect(refusal(s.alice.ctx)).toBe('older-store');
    }
  });

  it('a teammate whose clock is ahead does not lock everyone else out', () => {
    const { dir, alice, list } = setup();
    const ahead = new Date(Date.now() + 86_400_000).toISOString();
    forge(dir, list, { claims: alice.identity, project: list.project, body: JSON.stringify({ project: list.project, savedAt: ahead, secrets: { API_KEY: REAL } }) });
    openStore(alice.ctx);
    setSecret(alice.ctx, 'API_KEY', NEW);
    expect(Date.parse(inspectStore(alice.ctx).savedAt)).toBe(Date.parse(ahead) + 1);
  });

  // What this cannot do with no git history: there is nothing to compare with on first use, and the record is a file a program running as
  // you can delete.
  it('limit: is accepted outside git, where no newer store was ever used, or the record is gone', () => {
    const s = rolledBack();
    const file = join(s.alice.home, 'trust.json');
    const records = JSON.parse(readFileSync(file, 'utf8')) as Record<string, unknown>;
    writeFileSync(file, JSON.stringify(Object.fromEntries(Object.entries(records).filter(([k]) => !k.startsWith('store:')))));
    expect(openStore(s.alice.ctx)).toEqual({ API_KEY: REAL });
  });
});

describe('through the command line and the unlock process', () => {
  const PASS = 'correct horse battery staple';
  const agents: Array<() => void> = [];
  afterEach(() => {
    while (agents.length) agents.pop()!();
  });

  async function swapped() {
    const p = project({ version: 1, tasks: { show: { argv: ['node', 'show.js'], env: ['API_KEY'] } } }, { 'show.js': "require('fs').writeFileSync('ran', '1')" });
    const { identity } = new KeyFile(p.trustHome, 10).create(PASS);
    const ctx: StoreContext = { dir: p.dir, identity: memoryIdentityStore(identity), trust: new FileTrustStore(p.trustHome, approvalKey(identity)) };
    initStore(ctx, 'alice');
    ctx.trust.allow(p.manifestPath, loadManifest(readFileSync(p.manifestPath, 'utf8')).hash);
    forge(p.dir, readMembers(p.dir), { claims: generateIdentity().identity, project: readMembers(p.dir).project });
    return { p, identity };
  }

  it('list, set and run stop; no value is asked for and the task never starts', async () => {
    const { p } = await swapped();
    const asked: string[] = [];
    let printed = '';
    const stdout = sink();
    const deps: Partial<CliDeps> = { cwd: p.dir, home: p.trustHome, logN: 10, presence: yes, stdout: stdout.stream, stderr: stdout.stream, input: { read: async (q) => (asked.push(q), PASS) } };
    const before = readFileSync(join(p.dir, STORE_FILE));
    for (const args of [['list'], ['set', 'API_KEY'], ['unset', 'API_KEY'], ['run', 'show']]) {
      expect(await main(args, { out: (s) => (printed += s), err: (s) => (printed += s) }, deps), args.join(' ')).toBe(1);
    }
    expect(printed.match(/may have been replaced/g)).toHaveLength(4);
    expect(printed + stdout.text()).not.toContain(PLANTED);
    expect(asked.filter((q) => q.startsWith('Value'))).toEqual([]);
    expect(readFileSync(join(p.dir, STORE_FILE)).equals(before)).toBe(true);
    expect(() => readFileSync(join(p.dir, 'ran'))).toThrow();
  });

  it('the unlock process starts nothing', async () => {
    const { p, identity } = await swapped();
    const agent = await serveAgent({ identity, home: p.trustHome, ttlMs: 60_000, taskEnv: { PATH: process.env.PATH }, unconfined: true });
    agents.push(agent.close);
    const out = sink();
    await expect(runViaAgent(p.trustHome, p.manifestPath, 'show', out.stream, out.stream)).rejects.toMatchObject({ code: 'unknown-signer' });
    expect(() => readFileSync(join(p.dir, 'ran'))).toThrow();
  });

  it('a teammate is added from what "whoami" prints, pasted or from a file', async () => {
    const p = project({ version: 1, tasks: { show: { argv: ['node', 'show.js'], env: [] } } }, { 'show.js': '' });
    new KeyFile(p.trustHome, 10).create(PASS);
    let out = '';
    let err = '';
    const deps: Partial<CliDeps> = { cwd: p.dir, home: p.trustHome, logN: 10, presence: yes, input: { read: async () => PASS } };
    const run = (...args: string[]) => main(args, { out: (s) => (out += s), err: (s) => (err += s) }, deps);
    const bob = memberKeyOf(generateIdentity().identity);
    const carol = memberKeyOf(generateIdentity().identity);
    await run('init', 'alice');
    expect(await run('members', 'add', 'bob', bob.recipient), 'an age key alone').toBe(1);
    expect(await run('members', 'add', 'bob', 'no-such-file')).toBe(1);
    expect(await run('members', 'add', 'bob', formatMemberKey(bob))).toBe(0);
    writeFileSync(join(p.dir, 'carol.key'), `${formatMemberKey(carol)}\n`);
    expect(await run('members', 'add', 'carol', 'carol.key')).toBe(0);
    expect(readMembers(p.dir).members.map((m) => m.signer)).toEqual(expect.arrayContaining([bob.signer, carol.signer]));
    err = '';
    await run('list');
    expect(err).toContain('Last saved by alice');
    out = '';
    await run('whoami');
    expect(out.trim()).toBe(formatMemberKey({ ...readMembers(p.dir).members[0]! }));
  });
});
