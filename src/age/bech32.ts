// Bech32 as in BIP173, but with no length limit on the data part (age needs that: a post-quantum recipient is ~2000 characters).
const CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
const GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];

function polymod(values: number[]): number {
  let chk = 1;
  for (const v of values) {
    const top = chk >>> 25;
    chk = (((chk & 0x1ffffff) << 5) ^ v) >>> 0;
    for (let i = 0; i < 5; i++) if ((top >>> i) & 1) chk = (chk ^ (GEN[i] as number)) >>> 0;
  }
  return chk >>> 0;
}

function hrpExpand(hrp: string): number[] {
  const out: number[] = [];
  for (const ch of hrp) out.push(ch.charCodeAt(0) >> 5);
  out.push(0);
  for (const ch of hrp) out.push(ch.charCodeAt(0) & 31);
  return out;
}

function convertBits(data: number[], from: number, to: number, pad: boolean): number[] | null {
  let acc = 0;
  let bits = 0;
  const out: number[] = [];
  const max = (1 << to) - 1;
  for (const v of data) {
    if (v < 0 || v >> from !== 0) return null;
    acc = (acc << from) | v;
    bits += from;
    while (bits >= to) {
      bits -= to;
      out.push((acc >> bits) & max);
    }
    acc &= (1 << bits) - 1;
  }
  if (pad) {
    if (bits > 0) out.push((acc << (to - bits)) & max);
  } else if (bits >= from || ((acc << (to - bits)) & max) !== 0) {
    return null; // leftover bits that are not zero padding
  }
  return out;
}

/** Encode bytes. `hrp` is lowercase; pass `upper` for an all-uppercase string (age writes identities that way). */
export function bech32Encode(hrp: string, bytes: Uint8Array, upper = false): string {
  const data = convertBits([...bytes], 8, 5, true) as number[];
  const mod = polymod([...hrpExpand(hrp), ...data, 0, 0, 0, 0, 0, 0]) ^ 1;
  const check: number[] = [];
  for (let i = 0; i < 6; i++) check.push((mod >>> (5 * (5 - i))) & 31);
  const s = `${hrp}1${[...data, ...check].map((d) => CHARSET[d]).join('')}`;
  return upper ? s.toUpperCase() : s;
}

/** Decode a Bech32 string. Returns null for anything malformed: mixed case, bad characters, bad checksum, bad padding. */
export function bech32Decode(str: string): { hrp: string; bytes: Buffer; upper: boolean } | null {
  if (str !== str.toLowerCase() && str !== str.toUpperCase()) return null;
  const upper = str !== str.toLowerCase();
  const s = str.toLowerCase();
  const pos = s.lastIndexOf('1');
  if (pos < 1 || pos + 7 > s.length) return null;
  const hrp = s.slice(0, pos);
  for (const ch of hrp) {
    const c = ch.charCodeAt(0);
    if (c < 33 || c > 126) return null;
  }
  const data: number[] = [];
  for (const ch of s.slice(pos + 1)) {
    const d = CHARSET.indexOf(ch);
    if (d === -1) return null;
    data.push(d);
  }
  if (polymod([...hrpExpand(hrp), ...data]) !== 1) return null;
  const bytes = convertBits(data.slice(0, -6), 5, 8, false);
  return bytes ? { hrp, bytes: Buffer.from(bytes), upper } : null;
}
