// What Cairn remembers about secrets that got out, so that "replace this key" is not forgotten.
//
//   ~/.config/cairn/leaks.json    names, dates, places and a keyed fingerprint of each value; never a value
//
// A fingerprint ties a note to the value that leaked, not to the name: saving a new value ends the reminder, here and
// for a teammate's new value too. It is an HMAC under a key derived from your private key, so the file alone does not
// let anyone test guesses at a value.
//
// Limit: like the other records, a program running as you can delete the file. It is a memory, not a control.
import { createHmac, hkdfSync } from 'node:crypto';
import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

/** Anything outside printable ASCII is shown escaped, so a file name or a manifest cannot disguise what is on screen. */
export const visible = (s: string): string => s.replace(/[^\x20-\x7e]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`);

const short = (s: string): string => visible(s.length > 160 ? `${s.slice(0, 157)}...` : s);

export interface LeakNote {
  name: string;
  /** Set when the value got out: when that was noticed, and where it was. */
  leaked?: { at: string; where: string };
  /** The last time a task printed it and Cairn hid it. */
  printed?: { at: string; task: string };
  /** A person said this value does not need replacing. */
  dismissed?: boolean;
  /** The stores that held this value when they were last opened. */
  heldIn: string[];
}

type Notes = Record<string, LeakNote>;

const isMoment = (v: unknown, other: string): boolean =>
  v === undefined || (typeof v === 'object' && v !== null && ['at', other].every((k) => typeof (v as Record<string, unknown>)[k] === 'string'));

function isNote(v: unknown): v is LeakNote {
  if (typeof v !== 'object' || v === null) return false;
  const n = v as Partial<LeakNote>;
  return typeof n.name === 'string' && isMoment(n.leaked, 'where') && isMoment(n.printed, 'task') && Array.isArray(n.heldIn) && n.heldIn.every((p) => typeof p === 'string');
}

function readNotes(home: string): Notes | null {
  const file = join(home, 'leaks.json');
  if (!existsSync(file)) return {};
  try {
    const data = JSON.parse(readFileSync(file, 'utf8')) as unknown;
    if (typeof data !== 'object' || data === null || Array.isArray(data)) return null;
    return Object.values(data).every(isNote) ? (data as Notes) : null;
  } catch {
    return null;
  }
}

export const day = (at: string): string => short(at.slice(0, 10));

export const reminder = (n: LeakNote): string =>
  `Replace ${short(n.name)}: it got out (${short(n.leaked?.where ?? '')}, ${day(n.leaked?.at ?? '')}) and is still the value in use. Cancel it at its provider, then save the new one with "cairn set ${short(n.name)}".`;

/** The notes on values in the store at this path. Needs no key, so it goes by when the store was last opened. Null if unreadable. */
export function notesFor(home: string, storePath: string): LeakNote[] | null {
  const notes = readNotes(home);
  return notes && Object.values(notes).filter((n) => !n.dismissed && n.heldIn.includes(storePath));
}

export class LeakLog {
  private readonly key: Buffer;
  private readonly said = new Set<string>();
  private readonly replacing = new Set<string>();
  /** The store last opened: the one the values being noted are in. */
  private store = '';
  constructor(
    private readonly home: string,
    identity: string,
  ) {
    this.key = Buffer.from(hkdfSync('sha256', identity, '', 'cairn/leaks/v1', 32));
  }

  private id(name: string, value: string): string {
    return createHmac('sha256', this.key).update(JSON.stringify([name, value])).digest('hex');
  }

  private write(notes: Notes): void {
    mkdirSync(this.home, { recursive: true, mode: 0o700 });
    const file = join(this.home, 'leaks.json');
    const tmp = `${file}.${process.pid}.tmp`;
    writeFileSync(tmp, `${JSON.stringify(notes, null, 2)}\n`, { mode: 0o600 });
    chmodSync(tmp, 0o600);
    renameSync(tmp, file);
  }

  /** Change the note on one value. */
  private note(name: string, value: string, change: (n: LeakNote) => LeakNote): void {
    const notes = readNotes(this.home) ?? {};
    const id = this.id(name, value);
    const n = change(notes[id] ?? { name, heldIn: [] });
    if (this.store && !n.heldIn.includes(this.store)) n.heldIn = [...n.heldIn, this.store];
    notes[id] = n;
    this.write(notes);
  }

  /** Found somewhere it should not be. A value a person has dismissed stays dismissed. Returns whether it now needs replacing. */
  found(name: string, value: string, where: string): boolean {
    let open = true;
    this.note(name, value, (n) => {
      open = !n.dismissed;
      return { ...n, leaked: { at: n.leaked?.at ?? new Date().toISOString(), where } };
    });
    return open;
  }

  /** A person says it leaked. */
  mark(name: string, value: string): void {
    this.note(name, value, ({ dismissed, ...n }) => ({ ...n, leaked: n.leaked && !dismissed ? n.leaked : { at: new Date().toISOString(), where: 'you marked it' } }));
  }

  /** A person says this value does not need replacing. */
  dismiss(name: string, value: string): void {
    this.note(name, value, (n) => ({ ...n, dismissed: true }));
  }

  /** A task printed these, and they were hidden. Not being able to note it is no reason to fail the task. */
  printed(secrets: Record<string, string>, task: string): void {
    try {
      for (const [name, value] of Object.entries(secrets)) this.note(name, value, (n) => ({ ...n, printed: { at: new Date().toISOString(), task } }));
    } catch {
      /* the person has been told on screen */
    }
  }

  /** Say nothing about this name while a person is replacing it; afterwards, `done` lets a new value that has leaked too be named. */
  replace(name: string): { done: () => void } {
    this.replacing.add(name);
    return { done: () => void this.replacing.delete(name) };
  }

  /** Called with every store that is opened: say, once, which of its values still need replacing. */
  remind(storePath: string, secrets: Record<string, string>, warn: (message: string) => void): void {
    this.store = storePath;
    const notes = readNotes(this.home);
    if (!notes) {
      if (!this.said.has('')) warn('The record of leaked secrets (leaks.json) could not be read, so there may be some to replace. "cairn scan" looks again.');
      this.said.add('');
      return;
    }
    const held = new Set(Object.entries(secrets).map(([name, value]) => this.id(name, value)));
    let changed = false;
    for (const [id, n] of Object.entries(notes)) {
      const was = n.heldIn.includes(storePath);
      if (was !== held.has(id)) {
        n.heldIn = was ? n.heldIn.filter((p) => p !== storePath) : [...n.heldIn, storePath];
        changed = true;
      }
      if (held.has(id) && n.leaked && !n.dismissed && !this.said.has(id) && !this.replacing.has(n.name)) {
        this.said.add(id);
        warn(reminder(n));
      }
    }
    try {
      if (changed) this.write(notes);
    } catch {
      /* only "doctor" uses it, and the reminder has been given */
    }
  }
}
