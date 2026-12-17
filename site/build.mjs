// Writes public/index.html: one self-contained page. Run "npm run build" at the root first.
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { generateIdentity } from '../dist/age/index.js';
import { variantsOf } from '../dist/redact.js';
import { memberKeyOf } from '../dist/members.js';
import { sealStore } from '../dist/store.js';

const here = new URL('.', import.meta.url);
const read = (path) => readFileSync(new URL(path, here), 'utf8');

// The real redactor, with its one import swapped for the shim.
const shim = read('src/buffer-shim.js');
const compiled = read('../dist/redact.js');
const importLine = /^import \{ Buffer \} from 'node:buffer';\n/m;
if (!importLine.test(compiled)) throw new Error('redact.js no longer imports Buffer the way this build expects');
const redactor = compiled.replace(importLine, '').replace(/^export /gm, '').replace(/^\/\/# sourceMappingURL=.*$/m, '');

const check = join(mkdtempSync(join(tmpdir(), 'cairn-site-')), 'check.mjs');
writeFileSync(check, `${shim}\n${redactor}\nexport { variantsOf as inBrowser };\n`);
const { inBrowser } = await import(check);
for (const value of ['sk_live_made_up_4eC39Hq', 'p@ss word/+=?&', 'clé-secrète-ñ-☃', 'a'.repeat(100), 'abcdef', 'abcdefg', 'abcdefgh']) {
  if (JSON.stringify(inBrowser(value)) !== JSON.stringify(variantsOf(value))) throw new Error(`the browser redactor differs for ${value}`);
}
rmSync(check);

// A real store header, made from a throwaway key and a made-up value.
const { identity } = generateIdentity();
const list = { project: '0'.repeat(32), members: [{ name: 'alice', ...memberKeyOf(identity) }] };
const file = sealStore({ STRIPE_KEY: 'sk_live_made_up_value' }, identity, list);
const end = file.indexOf('\n--- ');
const [version, stanza, body] = file.subarray(0, end).toString('latin1').split('\n');
const mac = file.subarray(end + 1, end + 25).toString('latin1');
const sealed = [version, `${stanza.slice(0, 40)}…`, `${body.slice(0, 40)}…`, `${mac}…`].join('\n').replace(/</g, '&lt;').replace(/>/g, '&gt;');

const script = `${shim}\n${redactor}\n${read('src/app.js')}`.replace(/<\/script/gi, '<\\/script');
const page = read('src/page.html')
  .replace('/*STYLE*/', () => read('src/style.css'))
  .replace('/*SCRIPT*/', () => script)
  .replace('<!--SEALED-->', () => sealed);
rmSync(new URL('public/', here), { recursive: true, force: true });
cpSync(new URL('static/', here), new URL('public/', here), { recursive: true });
writeFileSync(new URL('public/index.html', here), page);
console.log(`public/index.html ${(page.length / 1024).toFixed(0)} KB`);
