import { closeSync, openSync, readSync, writeSync } from 'node:fs';
import { CairnError } from './errors.js';

/** Proof that a person, not a script, is at the keyboard. */
export interface Presence {
  /** Show `prompt`; true only if the person typed `challenge` back. */
  confirm(prompt: string, challenge: string): Promise<boolean>;
}

/**
 * Reads the answer from the controlling terminal (/dev/tty), never from stdin or arguments, so piping "yes" into the
 * command, or running it from a script with no terminal, does not approve anything.
 *
 * Limit: a program that has been given a pseudo-terminal can still type here. This stops unattended scripts and
 * non-interactive agent shells; it does not stop an agent that has taken over your terminal. A stronger check
 * (an operating-system prompt that needs your fingerprint) is planned; the interface is here so it can replace this.
 */
export function ttyPresence(): Presence {
  return {
    async confirm(prompt: string, challenge: string): Promise<boolean> {
      let fd: number;
      try {
        fd = openSync('/dev/tty', 'r+');
      } catch {
        throw new CairnError('no-human', 'This needs a person at a terminal, and there is no terminal here. Run it yourself in a terminal window.');
      }
      try {
        writeSync(fd, `${prompt}\nType ${challenge} to approve, anything else to cancel: `);
        const buf = Buffer.alloc(256);
        let line = '';
        while (!line.includes('\n')) {
          const n = readSync(fd, buf, 0, buf.length, null);
          if (n === 0) break;
          line += buf.toString('utf8', 0, n);
        }
        return line.trim() === challenge;
      } finally {
        closeSync(fd);
      }
    },
  };
}
