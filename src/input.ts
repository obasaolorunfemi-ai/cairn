import { openSync, writeSync } from 'node:fs';
import { ReadStream } from 'node:tty';
import { CairnError } from './errors.js';

/** Asks a person for a value without showing it. */
export interface SecretInput {
  read(prompt: string): Promise<string>;
}

/**
 * Reads one line from the controlling terminal with echo off. Never from arguments or stdin, so the value does not
 * land in shell history, process listings or a script. One line only.
 */
export function ttyInput(): SecretInput {
  return {
    read(prompt: string): Promise<string> {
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
            if (c === '\r' || c === '\n') {
              const rest = chunk.slice(i + 1).replace(/^\n/, '');
              return finish(rest ? new CairnError('multi-line', 'That was more than one line, which this prompt does not take. Nothing was saved.') : null);
            }
            if (c === '\u0003' || c === '\u0004') return finish(new CairnError('cancelled', 'Cancelled; nothing was saved.'));
            if (c === '\u007f' || c === '\b') value = value.slice(0, -1);
            else if (c === '\u0015') value = ''; // Ctrl-U
            else if (c >= ' ') value += c;
          }
        });
      });
    },
  };
}
