import { Buffer } from 'node:buffer';
import { describe, expect, it } from 'vitest';
import { createRedactor } from './redact.js';

const SECRET = 'sk_live_9f8e7d6c5b4a3210ZZ';
const r = createRedactor({ API_KEY: SECRET });

describe('redact: forms of a value', () => {
  it('replaces the raw value with its name', () => {
    expect(r.redact(`key=${SECRET}!`)).toBe('key=[cairn:API_KEY]!');
  });

  it('catches base64 at every alignment inside a longer payload', () => {
    for (let pad = 0; pad < 3; pad++) {
      for (let after = 0; after < 3; after++) {
        const payload = Buffer.from('x'.repeat(pad) + SECRET + 'y'.repeat(after)).toString('base64');
        expect(r.redact(payload), `pad ${pad}, after ${after}`).toContain('[cairn:API_KEY]');
      }
    }
  });

  it('catches base64url, hex (both cases), URL, JSON-escaped and reversed forms', () => {
    const bytes = Buffer.from(SECRET);
    const forms = [
      bytes.toString('base64url'),
      bytes.toString('hex'),
      bytes.toString('hex').toUpperCase(),
      encodeURIComponent(SECRET),
      [...SECRET].reverse().join(''),
    ];
    for (const f of forms) expect(r.redact(`out: ${f} end`), f).toContain('[cairn:API_KEY]');
    const tricky = createRedactor({ T: 'pa"ss\\word/with+chars=1' });
    expect(tricky.redact(JSON.stringify({ v: 'pa"ss\\word/with+chars=1' }))).toContain('[cairn:T]');
  });

  it('does not touch unrelated text', () => {
    const text = 'Compiled 41 modules in 1.2s. Listening on http://localhost:3000';
    expect(r.redact(text)).toBe(text);
  });

  it('skips values too short to redact safely and says so', () => {
    const short = createRedactor({ PORT: '3000', TOKEN: SECRET });
    expect(short.skipped).toEqual(['PORT']);
    expect(short.redact('port 3000')).toBe('port 3000');
  });

  it('puts the longer value first when one contains another', () => {
    const both = createRedactor({ SHORT: 'abcdef', LONG: 'abcdefghijkl' });
    expect(both.redact('abcdefghijkl')).toBe('[cairn:LONG]');
  });
});

describe('redact: streaming', () => {
  const text = `before ${SECRET} after`;
  const b64 = Buffer.from(SECRET).toString('base64');

  function viaStream(parts: string[]): string {
    const s = r.stream();
    return parts.map((p) => s.write(p)).join('') + s.flush();
  }

  it('never lets a value through when the chunks split it at any point', () => {
    for (const subject of [text, `data:${b64};`]) {
      const expected = r.redact(subject);
      for (let i = 1; i < subject.length; i++) {
        expect(viaStream([subject.slice(0, i), subject.slice(i)]), `split at ${i}`).toBe(expected);
      }
    }
  });

  it('survives one character at a time', () => {
    expect(viaStream([...text])).toBe(r.redact(text));
  });

  it('shows ordinary output straight away instead of holding it back', () => {
    const s = r.stream();
    expect(s.write('hello world\n')).toBe('hello world\n');
  });

  it('holds back only what could still become a secret', () => {
    const s = r.stream();
    expect(s.write('go sk_live_9f8e')).toBe('go ');
    expect(s.write('7d6c5b4a3210ZZ!')).toBe('[cairn:API_KEY]!');
    expect(s.flush()).toBe('');
  });
});
