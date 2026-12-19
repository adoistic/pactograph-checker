// A small DER (ASN.1) reader and writer: enough for RFC 3161 time stamps, X.509 certificates and ECDSA signatures.
import { concat, equalBytes } from './bytes';

export type Tlv = { tag: number; start: number; header: number; len: number; end: number; bytes: Uint8Array };

export const TAG = {
  BOOLEAN: 0x01,
  INTEGER: 0x02,
  BIT_STRING: 0x03,
  OCTET_STRING: 0x04,
  NULL: 0x05,
  OID: 0x06,
  UTF8: 0x0c,
  PRINTABLE: 0x13,
  IA5: 0x16,
  UTC_TIME: 0x17,
  GENERALIZED_TIME: 0x18,
  SEQUENCE: 0x30,
  SET: 0x31,
} as const;

/** Reads one TLV at `pos` of `buf` (definite lengths only, as DER requires). */
export function readTlv(buf: Uint8Array, pos: number, limit = buf.length): Tlv {
  if (pos + 2 > limit) throw new Error('der: truncated');
  const tag = buf[pos]!;
  if ((tag & 0x1f) === 0x1f) throw new Error('der: long tags are not supported');
  let len = buf[pos + 1]!;
  let header = 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n === 0 || n > 4) throw new Error('der: bad length');
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + buf[pos + 2 + i]!;
    header += n;
  }
  const end = pos + header + len;
  if (end > limit) throw new Error('der: truncated');
  return { tag, start: pos, header, len, end, bytes: buf.subarray(pos, end) };
}

/** The content bytes of a TLV. */
export const content = (buf: Uint8Array, t: Tlv): Uint8Array => buf.subarray(t.start + t.header, t.end);

/** The TLVs directly inside a constructed TLV. */
export function children(buf: Uint8Array, t: Tlv): Tlv[] {
  const out: Tlv[] = [];
  let p = t.start + t.header;
  while (p < t.end) {
    const c = readTlv(buf, p, t.end);
    out.push(c);
    p = c.end;
  }
  return out;
}

export function expect(t: Tlv | undefined, tag: number, what: string): Tlv {
  if (!t || t.tag !== tag) throw new Error(`der: expected ${what}`);
  return t;
}

export function oidToString(bytes: Uint8Array): string {
  const parts: number[] = [];
  let v = 0;
  for (let i = 0; i < bytes.length; i++) {
    v = v * 128 + (bytes[i]! & 0x7f);
    if (!(bytes[i]! & 0x80)) {
      if (parts.length === 0) {
        const first = v < 80 ? Math.floor(v / 40) : 2;
        parts.push(first, v - first * 40);
      } else parts.push(v);
      v = 0;
    }
  }
  return parts.join('.');
}

export function oidBytes(oid: string): Uint8Array {
  const nums = oid.split('.').map(Number);
  const out: number[] = [nums[0]! * 40 + nums[1]!];
  for (const n of nums.slice(2)) {
    const stack: number[] = [];
    let v = n;
    do {
      stack.unshift(v & 0x7f);
      v = Math.floor(v / 128);
    } while (v > 0);
    for (let i = 0; i < stack.length - 1; i++) stack[i]! |= 0x80;
    out.push(...stack);
  }
  return new Uint8Array(out);
}

/** GeneralizedTime ("20261219073412.408Z") or UTCTime ("261219073412Z") → Unix milliseconds. */
export function parseTime(t: Tlv, buf: Uint8Array): number {
  const s = new TextDecoder().decode(content(buf, t));
  const m = t.tag === TAG.GENERALIZED_TIME ? /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:[.,](\d{1,9}))?Z$/.exec(s) : /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(s);
  if (!m) throw new Error('der: bad time');
  let year = Number(m[1]);
  if (t.tag === TAG.UTC_TIME) year += year < 50 ? 2000 : 1900;
  const ms = m[7] ? Math.round(Number(`0.${m[7]}`) * 1000) : 0;
  return Date.UTC(year, Number(m[2]) - 1, Number(m[3]), Number(m[4]), Number(m[5]), Number(m[6])) + ms;
}

// ───────────── writing ─────────────

function lengthBytes(n: number): Uint8Array {
  if (n < 0x80) return new Uint8Array([n]);
  const out: number[] = [];
  let v = n;
  while (v > 0) {
    out.unshift(v & 0xff);
    v = Math.floor(v / 256);
  }
  return new Uint8Array([0x80 | out.length, ...out]);
}

export function tlv(tag: number, ...parts: Uint8Array[]): Uint8Array {
  const body = concat(...parts);
  return concat(new Uint8Array([tag]), lengthBytes(body.length), body);
}

/** A non-negative INTEGER from big-endian bytes (a leading zero is added when the top bit is set). */
export function integer(bytes: Uint8Array): Uint8Array {
  let b = bytes;
  let i = 0;
  while (i < b.length - 1 && b[i] === 0 && !(b[i + 1]! & 0x80)) i++;
  b = b.subarray(i);
  if (b[0]! & 0x80) b = concat(new Uint8Array([0]), b);
  return tlv(TAG.INTEGER, b);
}

export const smallInt = (n: number) => integer(new Uint8Array([n]));
export const oid = (s: string) => tlv(TAG.OID, oidBytes(s));
export const nul = () => new Uint8Array([0x05, 0x00]);

/** An INTEGER's value as unsigned big-endian bytes (leading zeros dropped). */
export function integerValue(buf: Uint8Array, t: Tlv): Uint8Array {
  let b = content(buf, t);
  while (b.length > 1 && b[0] === 0) b = b.subarray(1);
  return b;
}

export function sameInteger(a: Uint8Array, b: Uint8Array): boolean {
  const strip = (x: Uint8Array) => {
    let i = 0;
    while (i < x.length - 1 && x[i] === 0) i++;
    return x.subarray(i);
  };
  return equalBytes(strip(a), strip(b));
}

/** ECDSA: Web Crypto's r‖s (IEEE P1363) → the DER SEQUENCE { r, s } that Sigstore and X.509 use. */
export function ecdsaP1363ToDer(sig: Uint8Array): Uint8Array {
  const half = sig.length / 2;
  return tlv(TAG.SEQUENCE, integer(sig.subarray(0, half)), integer(sig.subarray(half)));
}

/** ECDSA: DER SEQUENCE { r, s } → r‖s, each padded to `size` bytes (32 for P-256). */
export function ecdsaDerToP1363(der: Uint8Array, size: number): Uint8Array {
  const seq = expect(readTlv(der, 0), TAG.SEQUENCE, 'signature');
  const [r, s] = children(der, seq);
  const pad = (b: Uint8Array) => {
    let x = b;
    while (x.length > size && x[0] === 0) x = x.subarray(1);
    if (x.length > size) throw new Error('der: bad signature');
    const out = new Uint8Array(size);
    out.set(x, size - x.length);
    return out;
  };
  return concat(pad(content(der, expect(r, TAG.INTEGER, 'r'))), pad(content(der, expect(s, TAG.INTEGER, 's'))));
}
