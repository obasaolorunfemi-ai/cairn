import { openSync, writeSync } from 'node:fs';
import { ReadStream } from 'node:tty';
import { CairnError } from './errors.js';

/** Asks a person for a value without showing it. */
export interface SecretInput {
  /** One line, or with `lines` everything up to Ctrl-D. */
  read(prompt: string, opts?: { lines?: boolean }): Promise<string>;
}

/**
 * Reads from the controlling terminal with echo off. Never from arguments or stdin, so the value does not
 * land in shell history, process listings or a script. Takes one line unless asked for several.
 */
export function ttyInput(): SecretInput {
  return {
    read(prompt: string, { lines = false } = {}): Promise<string> {
      let fd: number;
      try {
        fd = openSync('/dev/tty', 'r+');
      } catch {
        return Promise.reject(new CairnError('no-human', 'This needs a person at a terminal, and there is no terminal here. Run it yourself in a terminal window.'));
      }
      const tty = new ReadStream(fd);
      tty.setRawMode(true); // before the prompt, so nothing typed early is echoed
      writeSync(fd, `${prompt}: `);
      return new Promise((resolve, reject) => {
        let value = '';
        let last = '';
        let done = false;
        const finish = (error: CairnError | null): void => {
          if (done) return;
          done = true;
          // Wait a moment and swallow whatever is still arriving, so the rest of a long paste is not typed into the shell.
          setTimeout(() => {
            tty.setRawMode(false);
            writeSync(fd, '\n');
            tty.destroy();
            if (error) reject(error);
            else resolve(value);
          }, 60);
        };
        tty.setEncoding('utf8');
        tty.on('data', (chunk: string) => {
          if (done) return;
          for (let i = 0; i < chunk.length; i++) {
            const c = chunk[i] as string;
            if (lines && c === '\u0004') return finish(null);
            if (lines && (c === '\r' || c === '\n' || c === '\t')) {
              // A terminal sends Enter, and the line ends of a paste, as \r. A paste of Windows text has both.
              if (!(c === '\n' && last === '\r')) value += c === '\t' ? c : '\n';
            } else if (c === '\r' || c === '\n') {
              const rest = chunk.slice(i + 1).replace(/^\n/, '');
              return finish(rest ? new CairnError('multi-line', 'That was more than one line, which this prompt does not take. Nothing was saved. Use --multiline or --file for a value like a PEM key.') : null);
            }
            else if (c === '\u0003' || c === '\u0004') return finish(new CairnError('cancelled', 'Cancelled; nothing was saved.'));
            else if (c === '\u007f' || c === '\b') value = value.slice(0, -1);
            else if (c === '\u0015') value = ''; // Ctrl-U
            else if (c >= ' ') value += c;
            last = c;
          }
        });
      });
    },
  };
}
