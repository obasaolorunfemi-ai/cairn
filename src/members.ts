// Who the store is encrypted to, and whose signature on it counts. The list lives in the repository, so anyone who can
// change the repository can change it: adding a key here would let that key read the next save and sign stores. So the
// list is only used after a person on this machine has approved its exact contents (see store.ts).
import { createHash } from 'node:crypto';
import { parseRecipient, recipientOf } from './age/keys.js';
import { CairnError } from './errors.js';
import { signerId, signingPublicKeys } from './signing.js';

/** What one person sends to be added. Public: safe to share and commit. */
export interface MemberKey {
  /** A post-quantum age recipient, 'age1pq1…': the store is encrypted to it. */
  recipient: string;
  /** Names the keys this person signs with (see signing.ts). */
  signer: string;
}

export interface Member extends MemberKey {
  name: string;
}

export interface MemberList {
  /** Random, made once per store, so a signed store from another project is not accepted here. */
  project: string;
  members: Member[];
}

const NAME = /^[A-Za-z0-9._@-]{1,64}$/;
const SIGNER = /^[0-9a-f]{64}$/;
const PROJECT = /^[0-9a-f]{32}$/;

const bad = (why: string): never => {
  throw new CairnError('bad-members', `The member list is not valid: ${why}.`);
};

export const memberKeyOf = (identity: string): MemberKey => ({ recipient: recipientOf(identity), signer: signerId(signingPublicKeys(identity)) });

/** The one-line form that "cairn whoami" prints. */
export const formatMemberKey = (key: MemberKey): string => `${key.recipient}:${key.signer}`;

export function parseMemberKey(text: string): MemberKey {
  const [recipient = '', signer = '', ...rest] = text.trim().split(':');
  parseRecipient(recipient);
  if (!SIGNER.test(signer) || rest.length) throw new CairnError('bad-member-key', 'That is not a whole member key. Ask them for everything "cairn whoami" prints on its first line.');
  return { recipient, signer };
}

export function checkMembers(members: Member[]): Member[] {
  const names = new Set<string>();
  const keys = new Set<string>();
  for (const m of members) {
    if (typeof m?.name !== 'string' || !NAME.test(m.name)) bad('a name must be 1 to 64 letters, digits, dots, dashes, underscores or @');
    if (typeof m.recipient !== 'string') bad(`"${m.name}" has no recipient`);
    parseRecipient(m.recipient);
    if (typeof m.signer !== 'string' || !SIGNER.test(m.signer)) bad(`"${m.name}" has no signing key`);
    if (names.has(m.name)) bad(`"${m.name}" appears twice`);
    if (keys.has(m.recipient) || keys.has(m.signer)) bad(`"${m.name}" has the same key as another member`);
    names.add(m.name);
    keys.add(m.recipient).add(m.signer);
  }
  if (members.length === 0) bad('it is empty');
  return [...members].sort((a, b) => (a.name < b.name ? -1 : 1)).map((m) => ({ name: m.name, recipient: m.recipient, signer: m.signer }));
}

function checkList(list: MemberList): MemberList {
  if (typeof list.project !== 'string' || !PROJECT.test(list.project)) bad('it has no project id');
  return { project: list.project, members: checkMembers(list.members) };
}

export function parseMembers(text: string): MemberList {
  let data: unknown;
  try {
    data = JSON.parse(text);
  } catch {
    return bad('it is not JSON');
  }
  const d = data as { version?: unknown; project?: unknown; members?: unknown };
  if (d?.version === 1) return bad('it was made before stores were signed. Delete both cairn files, run "cairn init" and set the values again');
  if (d?.version !== 2 || !Array.isArray(d.members)) return bad('expected {"version": 2, "project": "…", "members": [...]}');
  return checkList({ project: d.project as string, members: d.members as Member[] });
}

export const serializeMembers = (list: MemberList): string => JSON.stringify({ version: 2, ...checkList(list) }, null, 2) + '\n';

/** Changes if the project, any name or any key changes; ignores order and layout. */
export const membersHash = (list: MemberList): string => createHash('sha256').update(JSON.stringify(checkList(list))).digest('hex');

const grouped = (hex: string): string => hex.replace(/(.{4})(?=.)/g, '$1 ');

/** A short fingerprint of one person's keys, for reading aloud to them. */
export const keyFingerprint = (key: MemberKey): string =>
  grouped(createHash('sha256').update(parseRecipient(key.recipient)).update(key.signer).digest('hex').slice(0, 16));

export const describeMembers = (list: MemberList): string =>
  [...list.members.map((m) => `  ${m.name.padEnd(20)} key ${keyFingerprint(m)}`), `  (project ${list.project.slice(0, 8)})`].join('\n');
