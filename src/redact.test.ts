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

describe('redact: values of several lines', () => {
  const line = (c: string) => `${c}IIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7${c.repeat(12)}`;
  const body = ['M', 'N', 'O'].map(line);
  const pem = `-----BEGIN PRIVATE KEY-----\n${body.join('\n')}\nshortEnd=\n-----END PRIVATE KEY-----\n`;
  const p = createRedactor({ PEM: pem });
  const clean = (out: string) => [...body, 'shortEnd='].forEach((l) => expect(out).not.toContain(l));

  it('is one label when printed as it is', () => {
    expect(p.redact(`key: ${pem}done`)).toBe('key: [cairn:PEM]done');
  });

  it('is caught line by line when indented, prefixed, joined or given other line ends', () => {
    for (const out of [pem.replace(/^/gm, '  '), pem.replace(/^/gm, '[web] '), pem.replaceAll('\n', '\r\n'), pem.replaceAll('\n', ''), body[1] as string, JSON.stringify({ pem })]) clean(p.redact(out));
  });

  it('is caught when the value holds its line ends as \\n and a program prints real ones, and the reverse', () => {
    const escaped = createRedactor({ PEM: pem.trim().replaceAll('\n', '\\n') });
    clean(escaped.redact(pem));
    clean(p.redact(pem.replaceAll('\n', '\\n')));
  });

  it('leaves the public header lines and unrelated text alone', () => {
    expect(p.redact('-----BEGIN PRIVATE KEY-----')).toBe('-----BEGIN PRIVATE KEY-----');
    expect(p.redact('Listening on 3000')).toBe('Listening on 3000');
  });

  it('never shows a line however the output is cut up', () => {
    const text = `a ${pem} b ${pem.replace(/^/gm, '> ')} c ${body[0]}`;
    for (let size = 1; size < 90; size += 4) {
      const s = p.stream();
      let out = '';
      for (let i = 0; i < text.length; i += size) out += s.write(text.slice(i, i + size));
      out += s.flush();
      clean(out);
      expect(out).toBe(p.redact(text));
    }
  });
});

describe('redact: fields inside a value', () => {
  const key = 'MIIEvQIBADANBgkqhkiG9w0BAQEFAASC';
  const account = { type: 'svc', private_key_id: 'a1b2c3d4e5f6a7b8', private_key: `-----BEGIN PRIVATE KEY-----\n${key}\n-----END PRIVATE KEY-----\n`, token_uri: 'https://oauth2.example.com/token', nested: [{ pass: 'hunter2-hunter2' }] };

  it('hides each one a program prints by itself, however the JSON is laid out', () => {
    for (const value of [JSON.stringify(account), JSON.stringify(account, null, 2)]) {
      const j = createRedactor({ ACCOUNT: value });
      expect(j.redact(`id ${account.private_key_id}`)).toBe('id [cairn:ACCOUNT]');
      expect(j.redact(account.private_key)).not.toContain(key);
      expect(j.redact('pass hunter2-hunter2')).toBe('pass [cairn:ACCOUNT]');
      expect(j.redact('POST https://oauth2.example.com/token')).toBe('POST https://oauth2.example.com/token');
    }
  });

  it('hides each value in a list of NAME=value lines, quoted or not', () => {
    const e = createRedactor({ FILE: 'A=first-secret\nexport B="second secret"\nC=x\n' });
    expect(e.redact('got first-secret and second secret, x')).toBe('got [cairn:FILE] and [cairn:FILE], x');
  });

  it('does not take apart a value that only looks like JSON', () => {
    expect(createRedactor({ K: '{not json at all' }).redact('not json')).toBe('not json');
  });
});
