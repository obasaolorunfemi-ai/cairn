// Writes the home, get started, dev and FAQ pages into public/, each self-contained. Run "npm run build" at the root first.
import { createHash } from 'node:crypto';
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { generateIdentity } from '../dist/age/index.js';
import { variantsOf } from '../dist/redact.js';
import { memberKeyOf } from '../dist/members.js';
import { sealStore } from '../dist/store.js';
import { drawings } from './src/iso.mjs';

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

const safe = (code) => code.replace(/<\/script/gi, '<\\/script');
const parts = {
  '/*STYLE*/': read('src/style.css'),
  '/*DEMO*/': safe(`${shim}\n${redactor}\n${read('src/demo.js')}`),
  '/*KEYS*/': safe(read('src/keys.js')),
  '/*SCRIPT*/': safe(read('src/app.js')),
  '<!--BAR-->': read('src/bar.html'),
  '<!--FOOTER-->': read('src/footer.html'),
  '<!--SEALED-->': sealed,
};
function build(source) {
  let page = read(source);
  for (const [mark, part] of Object.entries(parts)) page = page.replace(mark, () => part);
  return page.replace(/<!--ISO:(\w+)-->/g, (_, name) => {
    if (!drawings[name]) throw new Error(`no drawing called ${name}`);
    return drawings[name];
  });
}
rmSync(new URL('public/', here), { recursive: true, force: true });
cpSync(new URL('static/', here), new URL('public/', here), { recursive: true });
for (const folder of ['public/get-started/', 'public/dev/', 'public/faq/']) mkdirSync(new URL(folder, here));
const hashes = new Set();
for (const [source, target] of [['src/page.html', 'public/index.html'], ['src/start.html', 'public/get-started/index.html'], ['src/dev.html', 'public/dev/index.html'], ['src/faq.html', 'public/faq/index.html'], ['src/404.html', 'public/404.html']]) {
  const page = build(source);
  writeFileSync(new URL(target, here), page);
  for (const [, code] of page.matchAll(/<script[^>]*>([\s\S]*?)<\/script>/g)) hashes.add(`'sha256-${createHash('sha256').update(code).digest('base64')}'`);
  console.log(`${target} ${(page.length / 1024).toFixed(0)} KB`);
}

// Only these pages' own scripts may run, and nothing typed into them can be sent anywhere.
const policy = [
  "default-src 'none'",
  `script-src ${[...hashes].join(' ')}`,
  "style-src 'unsafe-inline' https://fonts.googleapis.com",
  'font-src https://fonts.gstatic.com',
  "img-src 'self' data:",
  "connect-src 'none'",
  "form-action 'none'",
  "base-uri 'none'",
  "frame-ancestors 'none'",
].join('; ');
const headers = `/*
  Content-Security-Policy: ${policy}
  Strict-Transport-Security: max-age=31536000
  X-Content-Type-Options: nosniff
  X-Frame-Options: DENY
  Referrer-Policy: strict-origin-when-cross-origin
  Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=()
  Cross-Origin-Opener-Policy: same-origin
`;
if (headers.split('\n').some((line) => line.length > 2000)) throw new Error('a header is over the 2,000 characters Cloudflare allows');
writeFileSync(new URL('public/_headers', here), headers);
