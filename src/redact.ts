import { Buffer } from 'node:buffer';

export interface RedactorOptions {
  /** Values shorter than this are not redacted (they would mangle ordinary output) and are listed in `skipped`. Default 6. */
  minLength?: number;
}

export interface RedactStream {
  /** Feed the next chunk; returns the text that is safe to show now. A tail that could be the start of a secret is held back. */
  write(chunk: string): string;
  /** Call once at the end; returns whatever was held back. */
  flush(): string;
}

export interface Redactor {
  redact(text: string): string;
  stream(): RedactStream;
  /** Names whose value was too short to redact. */
  readonly skipped: string[];
  readonly variantCount: number;
  /** How many copies of each secret have been replaced so far, by name. */
  readonly replaced: ReadonlyMap<string, number>;
}

const MIN_DERIVED = 6;

const urlAlphabet = (s: string): string => s.replace(/\+/g, '-').replace(/\//g, '_');
const escapeRe = (s: string): string => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

function percentAll(bytes: Buffer, upper: boolean): string {
  let out = '';
  for (const b of bytes) {
    const h = b.toString(16).padStart(2, '0');
    out += '%' + (upper ? h.toUpperCase() : h);
  }
  return out;
}

/**
 * Base64 of a value looks different depending on where in a longer payload it starts (three alignments) and
 * its first and last characters depend on the neighbouring bytes. Keep only the characters that do not.
 */
function base64Variants(bytes: Buffer): string[] {
  const out: string[] = [];
  for (let k = 0; k < 3; k++) {
    const core = Buffer.concat([Buffer.alloc(k), bytes]).toString('base64').replace(/=+$/, '');
    const head = [0, 2, 3][k] ?? 0;
    const tail = (k + bytes.length) % 3 === 0 ? 0 : 1;
    const stable = core.slice(head, core.length - tail);
    if (stable.length >= MIN_DERIVED) out.push(stable, urlAlphabet(stable));
  }
  return out;
}

// A line of a multi-line value that gives nothing away by itself: too short, or a PEM header such as "-----BEGIN KEY-----".
const MIN_LINE = 8;
const isSecretLine = (line: string): boolean => line.length >= MIN_LINE && !/^-----[A-Z0-9 ]+-----$/.test(line);

// An address with no password, query or fragment in it, such as the token endpoint in a service account file.
const PUBLIC_URL = /^https?:\/\/[^@?#\s]*$/;

/** The text fields of a value that is JSON, and their lines. */
function fieldsOf(value: string): string[] {
  if (!/^\s*[[{]/.test(value)) return [];
  const out: string[] = [];
  try {
    JSON.parse(value, (_key, v: unknown) => {
      if (typeof v === 'string') out.push(v, ...v.split(/\r\n|\r|\n/).map((l) => l.trim()));
      return v;
    });
  } catch {
    return [];
  }
  return out;
}

/**
 * Every form of a value that Cairn recognises in output: raw, reversed, hex, base64 (all alignments), URL, JSON-escaped.
 * Each line of a multi-line value counts too, because programs indent, prefix and re-wrap what they print, and so does
 * each field of one that is JSON or a list of NAME=value lines, because programs take those apart.
 */
export function variantsOf(value: string): string[] {
  return [...new Set([value, ...partsOf(value)].flatMap(formsOf))];
}

/** The pieces of a value that are secret in their own right: lines, JSON fields, the right-hand side of NAME=value. */
export function partsOf(value: string): string[] {
  // "\\n" written out, as in a key held in JSON or squeezed onto one line, also ends a line.
  const lines = value.split(/\r\n|\r|\n|\\n/);
  const parts = new Set(fieldsOf(value));
  if (lines.length > 1) {
    for (const line of lines) {
      parts.add(line.trim());
      const assigned = /^\s*(?:export\s+)?[A-Za-z_][\w.-]*\s*=\s*(["']?)(.*)\1\s*$/.exec(line)?.[2];
      if (assigned) parts.add(assigned);
    }
  }
  return [...parts].filter((part) => isSecretLine(part) && !PUBLIC_URL.test(part));
}

/** One text, in each encoding. */
export function formsOf(value: string): string[] {
  const bytes = Buffer.from(value, 'utf8');
  const set = new Set<string>([value]);
  const add = (s: string): void => {
    if (s.length >= MIN_DERIVED) set.add(s);
  };
  add([...value].reverse().join(''));
  const hex = bytes.toString('hex');
  add(hex);
  add(hex.toUpperCase());
  for (const b of base64Variants(bytes)) add(b);
  const pct = encodeURIComponent(value);
  add(pct);
  add(pct.replace(/%20/g, '+'));
  add(percentAll(bytes, false));
  add(percentAll(bytes, true));
  add(JSON.stringify(value).slice(1, -1));
  return [...set];
}

export function createRedactor(secrets: Record<string, string>, opts: RedactorOptions = {}): Redactor {
  const minLength = opts.minLength ?? 6;
  const nameOf = new Map<string, string>();
  const replaced = new Map<string, number>();
  const skipped: string[] = [];
  for (const [name, value] of Object.entries(secrets)) {
    if (typeof value !== 'string' || value.length < minLength) {
      skipped.push(name);
      continue;
    }
    for (const v of variantsOf(value)) if (!nameOf.has(v)) nameOf.set(v, name);
  }
  const variants = [...nameOf.keys()].sort((a, b) => b.length - a.length);
  const source = variants.length ? variants.map(escapeRe).join('|') : null;
  const maxLen = variants[0]?.length ?? 0;
  const byFirst = new Map<string, string[]>(); // a PEM key has hundreds of forms; only look at those that could match
  for (const v of variants) byFirst.set(v[0] as string, [...(byFirst.get(v[0] as string) ?? []), v]);

  const replaceAll = (text: string): string =>
    source
      ? text.replace(new RegExp(source, 'g'), (m) => {
          const name = nameOf.get(m) as string;
          replaced.set(name, (replaced.get(name) ?? 0) + 1);
          return `[cairn:${name}]`;
        })
      : text;

  const spans = (buf: string): Array<[number, number]> => {
    const out: Array<[number, number]> = [];
    if (!source) return out;
    const g = new RegExp(source, 'g');
    let m: RegExpExecArray | null;
    while ((m = g.exec(buf))) {
      out.push([m.index, m.index + m[0].length]);
      if (m[0].length === 0) g.lastIndex++;
    }
    return out;
  };

  /** Length of the longest tail of `buf` that is the beginning (not the whole) of some variant. */
  const partialSuffix = (buf: string): number => {
    for (let len = Math.min(buf.length, maxLen - 1); len > 0; len--) {
      const candidates = byFirst.get(buf[buf.length - len] as string);
      if (!candidates) continue;
      const tail = buf.slice(buf.length - len);
      if (candidates.some((v) => v.length > len && v.startsWith(tail))) return len;
    }
    return 0;
  };

  return {
    skipped,
    variantCount: variants.length,
    replaced,
    redact: replaceAll,
    stream(): RedactStream {
      let buf = '';
      return {
        write(chunk: string): string {
          buf += chunk;
          let cut = buf.length - partialSuffix(buf);
          for (const [start, end] of spans(buf)) {
            if (start < cut && end > cut) {
              cut = start;
              break;
            }
          }
          const head = buf.slice(0, cut);
          buf = buf.slice(cut);
          return replaceAll(head);
        },
        flush(): string {
          const rest = replaceAll(buf);
          buf = '';
          return rest;
        },
      };
    },
  };
}
