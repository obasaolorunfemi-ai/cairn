// The few parts of Node's Buffer that src/redact.ts uses, so the real redactor runs in a browser.
// build.mjs checks that it gives the same results as Node before writing the page.
class Buffer extends Uint8Array {
  static from(text) { return new Buffer(new TextEncoder().encode(text)); }
  static alloc(n) { return new Buffer(n); }
  static concat(parts) {
    const out = new Buffer(parts.reduce((n, p) => n + p.length, 0));
    let at = 0;
    for (const p of parts) { out.set(p, at); at += p.length; }
    return out;
  }
  toString(encoding) {
    if (encoding === 'hex') return Array.from(this, (b) => b.toString(16).padStart(2, '0')).join('');
    if (encoding === 'base64') return btoa(String.fromCharCode(...this));
    return new TextDecoder().decode(this);
  }
}
