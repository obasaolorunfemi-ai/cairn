import { mkdirSync, mkdtempSync, readFileSync, readdirSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Writable } from 'node:stream';

export function sink(): { stream: Writable; text: () => string } {
  let buf = '';
  const stream = new Writable({
    write(chunk, _enc, cb) {
      buf += chunk.toString();
      cb();
    },
  });
  return { stream, text: () => buf };
}

export function tempDir(label: string): string {
  return mkdtempSync(join(tmpdir(), `cairn-${label}-`));
}

/** A project folder with a manifest and any helper scripts, plus a private trust home. */
export function project(manifest: unknown, files: Record<string, string> = {}): { dir: string; manifestPath: string; trustHome: string } {
  const dir = tempDir('proj');
  mkdirSync(dir, { recursive: true });
  const manifestPath = join(dir, 'cairn.json');
  writeFileSync(manifestPath, typeof manifest === 'string' ? manifest : JSON.stringify(manifest, null, 2));
  for (const [name, body] of Object.entries(files)) writeFileSync(join(dir, name), body);
  return { dir, manifestPath, trustHome: tempDir('trust') };
}

/** Every file under `dir`, as bytes. Used to prove no plaintext secret was written anywhere. */
export function allFiles(dir: string): Buffer[] {
  const out: Buffer[] = [];
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    const st = statSync(p);
    if (st.isDirectory()) out.push(...allFiles(p));
    else out.push(readFileSync(p));
  }
  return out;
}
