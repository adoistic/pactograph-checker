// pactograph-checker 1.2.3 (Apache-2.0): https://github.com/adoistic/pactograph-checker
// src/bytes.ts
var enc = new TextEncoder();
var utf8 = (s) => enc.encode(s);
function toHex(bytes) {
  let out = "";
  for (const b of bytes) out += b.toString(16).padStart(2, "0");
  return out;
}
var HEX64 = /^[0-9a-f]{64}$/;
function fromHex(hex) {
  if (hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) throw new Error("not hex");
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}
function concat(...parts) {
  let n = 0;
  for (const p of parts) n += p.length;
  const out = new Uint8Array(n);
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}
function equalBytes(a, b) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
  return d === 0;
}
function compareBytes(a, b) {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) if (a[i] !== b[i]) return a[i] < b[i] ? -1 : 1;
  return a.length === b.length ? 0 : a.length < b.length ? -1 : 1;
}
function ab(bytes) {
  return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength);
}
async function sha256(bytes) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", ab(bytes)));
}
async function sha1(bytes) {
  return new Uint8Array(await crypto.subtle.digest("SHA-1", ab(bytes)));
}
function fromBase64(s) {
  const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/").replace(/\s+/g, ""));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
var RL = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8, 3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12, 1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2, 4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13];
var RR = [5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12, 6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2, 15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13, 8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14, 12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11];
var SL = [11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8, 7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12, 11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5, 11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12, 9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6];
var SR = [8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6, 9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11, 9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5, 15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8, 8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11];
var KL = [0, 1518500249, 1859775393, 2400959708, 2840853838];
var KR = [1352829926, 1548603684, 1836072691, 2053994217, 0];
var rotl = (x, n) => (x << n | x >>> 32 - n) >>> 0;
function rf(j, x, y, z) {
  if (j < 16) return (x ^ y ^ z) >>> 0;
  if (j < 32) return (x & y | ~x & z) >>> 0;
  if (j < 48) return ((x | ~y) ^ z) >>> 0;
  if (j < 64) return (x & z | y & ~z) >>> 0;
  return (x ^ (y | ~z)) >>> 0;
}
function ripemd160(msg) {
  const len = msg.length;
  const padded = new Uint8Array((len + 8 >> 6) * 64 + 64);
  padded.set(msg);
  padded[len] = 128;
  const dv = new DataView(padded.buffer);
  dv.setUint32(padded.length - 8, len * 8 >>> 0, true);
  dv.setUint32(padded.length - 4, Math.floor(len * 8 / 2 ** 32) >>> 0, true);
  let h0 = 1732584193, h1 = 4023233417, h2 = 2562383102, h3 = 271733878, h4 = 3285377520;
  const x = new Array(16);
  for (let off = 0; off < padded.length; off += 64) {
    for (let i = 0; i < 16; i++) x[i] = dv.getUint32(off + i * 4, true);
    let al = h0, bl = h1, cl = h2, dl = h3, el = h4;
    let ar = h0, br = h1, cr = h2, dr = h3, er = h4;
    for (let j = 0; j < 80; j++) {
      let t2 = rotl(al + rf(j, bl, cl, dl) + x[RL[j]] + KL[j >> 4] >>> 0, SL[j]) + el >>> 0;
      al = el;
      el = dl;
      dl = rotl(cl, 10);
      cl = bl;
      bl = t2;
      t2 = rotl(ar + rf(79 - j, br, cr, dr) + x[RR[j]] + KR[j >> 4] >>> 0, SR[j]) + er >>> 0;
      ar = er;
      er = dr;
      dr = rotl(cr, 10);
      cr = br;
      br = t2;
    }
    const t = h1 + cl + dr >>> 0;
    h1 = h2 + dl + er >>> 0;
    h2 = h3 + el + ar >>> 0;
    h3 = h4 + al + br >>> 0;
    h4 = h0 + bl + cr >>> 0;
    h0 = t;
  }
  const out = new Uint8Array(20);
  const ov = new DataView(out.buffer);
  [h0, h1, h2, h3, h4].forEach((h, i) => ov.setUint32(i * 4, h, true));
  return out;
}

// src/certs.ts
var PACTOGRAPH_SEAL_CERTS = ["-----BEGIN CERTIFICATE-----\nMIIDjDCCAnSgAwIBAgIUZkqFpkZH1VUKUuzBbsExyIgfG/4wDQYJKoZIhvcNAQEL\nBQAwTTErMCkGA1UEAwwiUGFjdG9ncmFwaCBkb2N1bWVudCBzZWFsIChwcmV2aWV3\nKTERMA8GA1UECgwIVGhvdGhpY2ExCzAJBgNVBAYTAklOMB4XDTI2MTIxOTA2NTI1\nMloXDTM2MTIxNjA2NTI1MlowTTErMCkGA1UEAwwiUGFjdG9ncmFwaCBkb2N1bWVu\ndCBzZWFsIChwcmV2aWV3KTERMA8GA1UECgwIVGhvdGhpY2ExCzAJBgNVBAYTAklO\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAzCGVgtOahbvSGyuSP0+V\nQRKsNlmguFiPHq9l/HoM2UyvHVwImYy3vLi6kVWxyPzJiC0FAbOGF4mYAYJZbzco\nFzNlaoy/yR4+OqtrqxPoIDzeyWfRt5weqGmkLdlFHLkmmoaJ22OnU78Jex0iHJEN\ntwwEXWeZdYcc/BjWRA0ffh099glwwjJN1LMbw7bcegRxJLkv3rfKR0ELlnSN88LQ\n5N+p4R4DwuIsjatzJzYnXM60/T91Q4/k8PhPflxO01xCEXXOVdXplwgw9QGw+T/5\n4x6e1mwAYit2q/ArytgtxmyutruI0sityso7zwW2fSiDhUR2I/6+Bt+96Hgxm1I4\nFwIDAQABo2QwYjAdBgNVHQ4EFgQUq46Ub7dqQQQAoR7DSPfd0Z/NW5cwDwYDVR0T\nAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCBsAwIAYDVR0lBBkwFwYKKwYBBAGCNwoD\nDAYJKoZIhvcvAQEFMA0GCSqGSIb3DQEBCwUAA4IBAQCouXJl7FIwXJUVI0or6D0T\nwWkNhJvGEBmWcn6q+832RTE3k0JQZweH/Zzu7cvXwbtJu/dbrT/j71ZxJ+5p5Ej8\n5PVdsWtIOjCRDuSI4pnsgrP6GCcvqqXJQ5sjQcPG/j8nOqPXwClSpLoG2CXvk2ZQ\nhbmj7bVjMpgdClCULo3MW7/WMtaTq5TtPCDtwaPuVMzjzwQXUfpnZ9hiTly0ur9u\nl8WYpVvdbvjHMHWSIlMdWVbjWQNt6IhQOiSLuiED6eLWG+x6MATbpGMEtDntnNx6\ndTh71wDBok29amk9pK06XwQ5njsLsTG/uJx8BcTBOOXc+aC9R84gzQGGlaeyz7km\n-----END CERTIFICATE-----", "-----BEGIN CERTIFICATE-----\nMIIDeDCCAmCgAwIBAgIUaW6cKl9h3zVgucj50qycwx9t/08wDQYJKoZIhvcNAQEL\nBQAwQzEhMB8GA1UEAwwYUGFjdG9ncmFwaCBkb2N1bWVudCBzZWFsMREwDwYDVQQK\nDAhUaG90aGljYTELMAkGA1UEBhMCSU4wHhcNMjYxMjE5MTUyMDUwWhcNMzYxMjE2\nMTUyMDUwWjBDMSEwHwYDVQQDDBhQYWN0b2dyYXBoIGRvY3VtZW50IHNlYWwxETAP\nBgNVBAoMCFRob3RoaWNhMQswCQYDVQQGEwJJTjCCASIwDQYJKoZIhvcNAQEBBQAD\nggEPADCCAQoCggEBALQuBmlj3+7twCSdkn1xTQZonuHhm/VF5eUgvru+opyPjYiU\naHkb9aKm8K4TZ8EbskKikLuMRw+EachxpjSZmrGICNWtPJh0ajFDNr8/M2R6p90z\nlC1vSXflVdsnqtEMCHWFsbIBZ8+RCLIXi4wHINj17v+KoCYh6w0sUwu3KkQDM9Zf\nenwFyVD9zUTpVqbR1DJbNLRN44FBuCHtkj5m11sBltZqx9cbmR4RxjM7Y89y0nJC\najX4QorOrmSSJM7LVugyKXHyx5462OCtLrk30Fow1ptb0j3GWaGTj4RXCZGogYQl\nmg7CJCXbB4KLKoJD7SmQdwg+Tla957PvJxlh07cCAwEAAaNkMGIwHQYDVR0OBBYE\nFL6RqyfAdfVDjAbN9rarezGMLA8VMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/\nBAQDAgbAMCAGA1UdJQQZMBcGCisGAQQBgjcKAwwGCSqGSIb3LwEBBTANBgkqhkiG\n9w0BAQsFAAOCAQEAey+hDzs0FFerucuY17NQ83S90Ik13CP7hz1gS7r0M92QJfAv\nIRa4Tng52NWBm1zcrhY5PL4LykUHPmYMm0AEVeB3j6eOddX2w+LqgWvA0OfrNflh\ngv15DFX2p0vYvHMC0S2wJY3ejbkwClzI6EVFhJdprbxsza6WBtZ2z58437H35WQu\nZc2VdCgE1SHXVThTgnYKgzszkujOmmQekbLZ0bBLsc/aWmzBTn1P79D1oMxuu9RQ\nR3DhXB1ACzzR0OA5KBE4VTwPMRKXLaEJ8UF2alQtJi0FxhH7qEEGjitTnm3coKwV\nEE6h29pf7dBtHdkdi3HYqSd5gmP50nRYGANp/g==\n-----END CERTIFICATE-----"];
var PACTOGRAPH_LOG_KEYS = ["-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEvNcK6g62fv4gSvmbyyXXInl6Gg1l\nr9qehcCzPDmF1onz1xK38APV/2L3WWehRzFQwYe4n6i3783FAtzrpCop9A==\n-----END PUBLIC KEY-----", "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEi8A1lZjx75BPsxYtOX6mEdoPQ6rb\n471UcuqL2D1KI5xogZNInXdicoLldDlC3HI+qbVRaAkcVcZdrGtlUuMuIQ==\n-----END PUBLIC KEY-----"];

// src/merkle.ts
function leafHash(docSha256, salt) {
  if (docSha256.length !== 32 || salt.length !== 32) throw new Error("leafHash: 32-byte fingerprint and salt expected");
  return sha256(concat(docSha256, salt));
}
async function buildLevels(leaves) {
  if (leaves.length === 0) throw new Error("buildLevels: no leaves");
  let level = [...leaves].sort(compareBytes);
  const levels = [level];
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i];
      const right = level[i + 1];
      next.push(right ? await sha256(concat(left, right)) : left);
    }
    levels.push(next);
    level = next;
  }
  return levels;
}
function pathFor(levels, index) {
  const path = [];
  let i = index;
  for (let d = 0; d < levels.length - 1; d++) {
    const level = levels[d];
    const isRight = i % 2 === 1;
    const sibling = isRight ? level[i - 1] : level[i + 1];
    if (sibling) path.push([isRight ? "L" : "R", toHex(sibling)]);
    i = Math.floor(i / 2);
  }
  return path;
}
async function rootFromPath(leaf, path) {
  let cur = leaf;
  for (const [side, sib] of path) {
    const s = fromHex(sib);
    if (s.length !== 32 || side !== "L" && side !== "R") throw new Error("bad path step");
    cur = await sha256(side === "R" ? concat(cur, s) : concat(s, cur));
  }
  return cur;
}
async function pathReachesRoot(leaf, path, root) {
  try {
    return equalBytes(await rootFromPath(leaf, path), root);
  } catch {
    return false;
  }
}
function isPath(v) {
  return Array.isArray(v) && v.length <= 64 && v.every((s) => Array.isArray(s) && s.length === 2 && (s[0] === "L" || s[0] === "R") && typeof s[1] === "string" && /^[0-9a-f]{64}$/.test(s[1]));
}

// src/ots.ts
var OP_SHA1 = 2;
var OP_RIPEMD160 = 3;
var OP_SHA256 = 8;
var OP_APPEND = 240;
var OP_PREPEND = 241;
var OP_REVERSE = 242;
var OP_HEXLIFY = 243;
var TAG_PENDING = new Uint8Array([131, 223, 227, 13, 46, 249, 12, 142]);
var TAG_BITCOIN = new Uint8Array([5, 136, 150, 13, 115, 215, 25, 1]);
var TAG_LITECOIN = new Uint8Array([6, 134, 154, 13, 115, 215, 27, 69]);
var HEADER_MAGIC = new Uint8Array([
  0,
  79,
  112,
  101,
  110,
  84,
  105,
  109,
  101,
  115,
  116,
  97,
  109,
  112,
  115,
  0,
  0,
  80,
  114,
  111,
  111,
  102,
  0,
  191,
  137,
  226,
  232,
  132,
  232,
  146,
  148
]);
var MAX_ARG = 4096;
var MAX_PAYLOAD = 8192;
var MAX_DEPTH = 256;
var Reader = class {
  constructor(buf) {
    this.buf = buf;
  }
  pos = 0;
  byte() {
    if (this.pos >= this.buf.length) throw new Error("ots: truncated");
    return this.buf[this.pos++];
  }
  bytes(n) {
    if (this.pos + n > this.buf.length) throw new Error("ots: truncated");
    const out = this.buf.slice(this.pos, this.pos + n);
    this.pos += n;
    return out;
  }
  varuint() {
    let value = 0;
    let shift = 0;
    for (; ; ) {
      const b = this.byte();
      value += (b & 127) * 2 ** shift;
      if (!(b & 128)) break;
      shift += 7;
      if (shift > 49) throw new Error("ots: varuint too large");
    }
    return value;
  }
  varbytes(max) {
    const n = this.varuint();
    if (n > max) throw new Error("ots: too long");
    return this.bytes(n);
  }
  get done() {
    return this.pos >= this.buf.length;
  }
};
async function applyOp(op, msg) {
  switch (op.tag) {
    case OP_SHA256:
      return sha256(msg);
    case OP_SHA1:
      return sha1(msg);
    case OP_RIPEMD160:
      return ripemd160(msg);
    case OP_APPEND:
      return concat(msg, op.arg);
    case OP_PREPEND:
      return concat(op.arg, msg);
    case OP_REVERSE:
      return msg.slice().reverse();
    case OP_HEXLIFY:
      return utf8(toHex(msg));
    default:
      throw new Error(`ots: unsupported operation 0x${op.tag.toString(16)}`);
  }
}
function readOp(r, tag) {
  if (tag === OP_APPEND || tag === OP_PREPEND) {
    const arg = r.varbytes(MAX_ARG);
    if (arg.length === 0) throw new Error("ots: empty argument");
    return { tag, arg };
  }
  if (tag === OP_SHA256 || tag === OP_SHA1 || tag === OP_RIPEMD160 || tag === OP_REVERSE || tag === OP_HEXLIFY) return { tag };
  throw new Error(`ots: unknown operation 0x${tag.toString(16)}`);
}
function readAttestationRaw(r) {
  const tag = r.bytes(8);
  const payload = r.varbytes(MAX_PAYLOAD);
  return { tag, payload };
}
function readAttestation(a) {
  const r = new Reader(a.payload);
  if (equalBytes(a.tag, TAG_PENDING)) {
    const uri = new TextDecoder().decode(r.varbytes(1e3));
    if (!/^https?:\/\/[A-Za-z0-9.\-:/_]+$/.test(uri)) throw new Error("ots: bad calendar address");
    return { kind: "pending", uri };
  }
  if (equalBytes(a.tag, TAG_BITCOIN)) return { kind: "bitcoin", height: r.varuint() };
  if (equalBytes(a.tag, TAG_LITECOIN)) return { kind: "litecoin", height: r.varuint() };
  return { kind: "unknown", tag: toHex(a.tag) };
}
async function readTimestamp(r, msg, depth = 0) {
  if (depth > MAX_DEPTH) throw new Error("ots: too deep");
  const node = { msg, attestations: [], ops: [] };
  const item = async (tag2) => {
    if (tag2 === 0) {
      node.attestations.push(readAttestationRaw(r));
    } else {
      const op = readOp(r, tag2);
      const child = await readTimestamp(r, await applyOp(op, msg), depth + 1);
      node.ops.push({ op, node: child });
    }
  };
  let tag = r.byte();
  while (tag === 255) {
    await item(r.byte());
    tag = r.byte();
  }
  await item(tag);
  return node;
}
async function parseTimestamp(bytes, digest) {
  const r = new Reader(bytes);
  const node = await readTimestamp(r, digest);
  if (!r.done) throw new Error("ots: trailing bytes");
  return node;
}
function attestationsOf(node) {
  const out = [];
  const walk = (n) => {
    for (const a of n.attestations) {
      try {
        out.push({ msg: n.msg, att: readAttestation(a) });
      } catch {
        out.push({ msg: n.msg, att: { kind: "unknown", tag: toHex(a.tag) } });
      }
    }
    for (const o of n.ops) walk(o.node);
  };
  walk(node);
  return out;
}
async function readDetachedFile(bytes) {
  const r = new Reader(bytes);
  if (!equalBytes(r.bytes(HEADER_MAGIC.length), HEADER_MAGIC)) throw new Error("ots: not an OpenTimestamps proof");
  if (r.varuint() !== 1) throw new Error("ots: unknown version");
  if (r.byte() !== OP_SHA256) throw new Error("ots: only SHA-256 proofs are supported");
  const fileSha256 = r.bytes(32);
  const node = await readTimestamp(r, fileSha256);
  if (!r.done) throw new Error("ots: trailing bytes");
  return { fileSha256, node };
}

// src/der.ts
var TAG = {
  BOOLEAN: 1,
  INTEGER: 2,
  BIT_STRING: 3,
  OCTET_STRING: 4,
  NULL: 5,
  OID: 6,
  UTF8: 12,
  PRINTABLE: 19,
  IA5: 22,
  UTC_TIME: 23,
  GENERALIZED_TIME: 24,
  SEQUENCE: 48,
  SET: 49
};
function readTlv(buf, pos, limit = buf.length) {
  if (pos + 2 > limit) throw new Error("der: truncated");
  const tag = buf[pos];
  if ((tag & 31) === 31) throw new Error("der: long tags are not supported");
  let len = buf[pos + 1];
  let header = 2;
  if (len & 128) {
    const n = len & 127;
    if (n === 0 || n > 4) throw new Error("der: bad length");
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + buf[pos + 2 + i];
    header += n;
  }
  const end = pos + header + len;
  if (end > limit) throw new Error("der: truncated");
  return { tag, start: pos, header, len, end, bytes: buf.subarray(pos, end) };
}
var content = (buf, t) => buf.subarray(t.start + t.header, t.end);
function children(buf, t) {
  const out = [];
  let p = t.start + t.header;
  while (p < t.end) {
    const c = readTlv(buf, p, t.end);
    out.push(c);
    p = c.end;
  }
  return out;
}
function expect(t, tag, what) {
  if (!t || t.tag !== tag) throw new Error(`der: expected ${what}`);
  return t;
}
function oidToString(bytes) {
  const parts = [];
  let v = 0;
  for (let i = 0; i < bytes.length; i++) {
    v = v * 128 + (bytes[i] & 127);
    if (!(bytes[i] & 128)) {
      if (parts.length === 0) {
        const first = v < 80 ? Math.floor(v / 40) : 2;
        parts.push(first, v - first * 40);
      } else parts.push(v);
      v = 0;
    }
  }
  return parts.join(".");
}
function parseTime(t, buf) {
  const s = new TextDecoder().decode(content(buf, t));
  const m = t.tag === TAG.GENERALIZED_TIME ? /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:[.,](\d{1,9}))?Z$/.exec(s) : /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(s);
  if (!m) throw new Error("der: bad time");
  let year = Number(m[1]);
  if (t.tag === TAG.UTC_TIME) year += year < 50 ? 2e3 : 1900;
  const ms = m[7] ? Math.round(Number(`0.${m[7]}`) * 1e3) : 0;
  return Date.UTC(year, Number(m[2]) - 1, Number(m[3]), Number(m[4]), Number(m[5]), Number(m[6])) + ms;
}
function integerValue(buf, t) {
  let b = content(buf, t);
  while (b.length > 1 && b[0] === 0) b = b.subarray(1);
  return b;
}
function sameInteger(a, b) {
  const strip = (x) => {
    let i = 0;
    while (i < x.length - 1 && x[i] === 0) i++;
    return x.subarray(i);
  };
  return equalBytes(strip(a), strip(b));
}
function ecdsaDerToP1363(der2, size) {
  const seq = expect(readTlv(der2, 0), TAG.SEQUENCE, "signature");
  const [r, s] = children(der2, seq);
  const pad = (b) => {
    let x = b;
    while (x.length > size && x[0] === 0) x = x.subarray(1);
    if (x.length > size) throw new Error("der: bad signature");
    const out = new Uint8Array(size);
    out.set(x, size - x.length);
    return out;
  };
  return concat(pad(content(der2, expect(r, TAG.INTEGER, "r"))), pad(content(der2, expect(s, TAG.INTEGER, "s"))));
}

// src/rekor.ts
var rekorSearchUrl = (logIndex) => `https://search.sigstore.dev/?logIndex=${logIndex}`;
async function acceptRekorEntry(json, root) {
  if (!json || typeof json !== "object") throw new Error("rekor: not an entry");
  const pairs = Object.entries(json);
  if (pairs.length !== 1) throw new Error("rekor: expected one entry");
  const [uuid, raw] = pairs[0];
  if (!/^[0-9a-f]{64,80}$/.test(uuid) || !raw || typeof raw !== "object") throw new Error("rekor: bad entry");
  const logIndex = raw.logIndex;
  const integratedTime = raw.integratedTime;
  if (typeof logIndex !== "number" || typeof integratedTime !== "number" || typeof raw.body !== "string") throw new Error("rekor: bad entry");
  const body = JSON.parse(new TextDecoder().decode(fromBase64(raw.body)));
  const expected = toHex(await sha256(root));
  if (body.kind !== "hashedrekord" || body.spec?.data?.hash?.algorithm !== "sha256" || body.spec.data.hash.value !== expected) throw new Error("rekor: the entry is for something else");
  const pk = body.spec.signature?.publicKey?.content;
  const sig = body.spec.signature?.content;
  return {
    uuid,
    logIndex,
    integratedTime,
    logID: String(raw.logID ?? ""),
    body: raw.body,
    publicKeyPem: pk ? new TextDecoder().decode(fromBase64(pk)) : null,
    signature: sig ? fromBase64(sig) : null,
    verification: raw.verification
  };
}
var der = (pem) => fromBase64(pem.replace(/-----[A-Z ]+-----/g, "").replace(/\s+/g, ""));
async function rekorSignatureOk(entry, root) {
  if (!entry.publicKeyPem || !entry.signature) return false;
  try {
    const key = await crypto.subtle.importKey("spki", ab(der(entry.publicKeyPem)), { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    return await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, ab(ecdsaDerToP1363(entry.signature, 32)), ab(root));
  } catch {
    return false;
  }
}
function samePublicKey(a, b) {
  try {
    return toHex(der(a)) === toHex(der(b));
  } catch {
    return false;
  }
}

// src/tsa.ts
var OID_SIGNED_DATA = "1.2.840.113549.1.7.2";
var OID_TST_INFO = "1.2.840.113549.1.9.16.1.4";
function tstInfoFrom(buf, token) {
  const ci = children(buf, expect(token, TAG.SEQUENCE, "ContentInfo"));
  if (oidToString(content(buf, expect(ci[0], TAG.OID, "contentType"))) !== OID_SIGNED_DATA) throw new Error("tsa: not signed data");
  const explicit = expect(ci[1], 160, "[0]");
  const sd = children(buf, expect(children(buf, explicit)[0], TAG.SEQUENCE, "SignedData"));
  const encap = children(buf, expect(sd[2], TAG.SEQUENCE, "EncapsulatedContentInfo"));
  if (oidToString(content(buf, expect(encap[0], TAG.OID, "eContentType"))) !== OID_TST_INFO) throw new Error("tsa: not a time-stamp token");
  const octets = expect(children(buf, expect(encap[1], 160, "[0] eContent"))[0], TAG.OCTET_STRING, "eContent");
  return { info: content(buf, octets) };
}
function readTimeStampResponse(der2) {
  const top = expect(readTlv(der2, 0), TAG.SEQUENCE, "TimeStampResp");
  if (top.end !== der2.length) throw new Error("tsa: trailing bytes");
  const parts = children(der2, top);
  const statusInfo = children(der2, expect(parts[0], TAG.SEQUENCE, "PKIStatusInfo"));
  const status = parseInt(toHex(integerValue(der2, expect(statusInfo[0], TAG.INTEGER, "status"))) || "0", 16);
  if (status > 1) throw new Error(`tsa: refused (status ${status})`);
  const token = parts[1];
  if (!token) throw new Error("tsa: no token");
  const { info } = tstInfoFrom(der2, token);
  const t = children(info, expect(readTlv(info, 0), TAG.SEQUENCE, "TSTInfo"));
  let i = 0;
  expect(t[i++], TAG.INTEGER, "version");
  const policy = oidToString(content(info, expect(t[i++], TAG.OID, "policy")));
  const imprint = children(info, expect(t[i++], TAG.SEQUENCE, "messageImprint"));
  const alg = oidToString(content(info, expect(children(info, expect(imprint[0], TAG.SEQUENCE, "algorithm"))[0], TAG.OID, "algorithm oid")));
  const hashed = content(info, expect(imprint[1], TAG.OCTET_STRING, "hashedMessage"));
  const serial = toHex(integerValue(info, expect(t[i++], TAG.INTEGER, "serialNumber")));
  const genTime = parseTime(expect(t[i++], TAG.GENERALIZED_TIME, "genTime"), info);
  let nonce = null;
  for (; i < t.length; i++) {
    if (t[i].tag === TAG.INTEGER) {
      nonce = toHex(integerValue(info, t[i]));
      break;
    }
  }
  return { status, genTime, hashAlgorithm: alg, hashedMessage: toHex(hashed), nonce, serial, policy, token: token.bytes };
}

// src/zip.ts
var crcTable = null;
function crc32(bytes) {
  if (!crcTable) {
    crcTable = new Uint32Array(256);
    for (let n = 0; n < 256; n++) {
      let c = n;
      for (let k = 0; k < 8; k++) c = c & 1 ? 3988292384 ^ c >>> 1 : c >>> 1;
      crcTable[n] = c >>> 0;
    }
  }
  let crc = 4294967295;
  for (const b of bytes) crc = crcTable[(crc ^ b) & 255] ^ crc >>> 8;
  return (crc ^ 4294967295) >>> 0;
}
function dosTime(at) {
  const y = Math.max(1980, at.getUTCFullYear());
  return {
    time: at.getUTCHours() << 11 | at.getUTCMinutes() << 5 | Math.floor(at.getUTCSeconds() / 2),
    date: y - 1980 << 9 | at.getUTCMonth() + 1 << 5 | at.getUTCDate()
  };
}
function zip(entries, at = /* @__PURE__ */ new Date()) {
  const { time, date } = dosTime(at);
  const locals = [];
  const centrals = [];
  let offset = 0;
  for (const e of entries) {
    const name = utf8(e.name);
    const crc = crc32(e.data);
    const local = new Uint8Array(30 + name.length);
    const lv = new DataView(local.buffer);
    lv.setUint32(0, 67324752, true);
    lv.setUint16(4, 20, true);
    lv.setUint16(6, 2048, true);
    lv.setUint16(8, 0, true);
    lv.setUint16(10, time, true);
    lv.setUint16(12, date, true);
    lv.setUint32(14, crc, true);
    lv.setUint32(18, e.data.length, true);
    lv.setUint32(22, e.data.length, true);
    lv.setUint16(26, name.length, true);
    local.set(name, 30);
    const central = new Uint8Array(46 + name.length);
    const cv = new DataView(central.buffer);
    cv.setUint32(0, 33639248, true);
    cv.setUint16(4, 20, true);
    cv.setUint16(6, 20, true);
    cv.setUint16(8, 2048, true);
    cv.setUint16(10, 0, true);
    cv.setUint16(12, time, true);
    cv.setUint16(14, date, true);
    cv.setUint32(16, crc, true);
    cv.setUint32(20, e.data.length, true);
    cv.setUint32(24, e.data.length, true);
    cv.setUint16(28, name.length, true);
    cv.setUint32(42, offset, true);
    central.set(name, 46);
    locals.push(local, e.data);
    centrals.push(central);
    offset += local.length + e.data.length;
  }
  const dir = concat(...centrals);
  const end = new Uint8Array(22);
  const ev = new DataView(end.buffer);
  ev.setUint32(0, 101010256, true);
  ev.setUint16(8, entries.length, true);
  ev.setUint16(10, entries.length, true);
  ev.setUint32(12, dir.length, true);
  ev.setUint32(16, offset, true);
  return concat(...locals, dir, end);
}
function unzip(bytes, maxFiles = 200) {
  const v = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let eocd = -1;
  for (let i = bytes.length - 22; i >= Math.max(0, bytes.length - 22 - 65535); i--) {
    if (v.getUint32(i, true) === 101010256) {
      eocd = i;
      break;
    }
  }
  if (eocd < 0) throw new Error("zip: not a zip file");
  const count = v.getUint16(eocd + 10, true);
  let p = v.getUint32(eocd + 16, true);
  if (count > maxFiles) throw new Error("zip: too many files");
  const files = [];
  const compressed = [];
  const dec2 = new TextDecoder();
  for (let n = 0; n < count; n++) {
    if (p + 46 > bytes.length || v.getUint32(p, true) !== 33639248) throw new Error("zip: broken directory");
    const method = v.getUint16(p + 10, true);
    const size = v.getUint32(p + 20, true);
    const nameLen = v.getUint16(p + 28, true);
    const extraLen = v.getUint16(p + 30, true);
    const commentLen = v.getUint16(p + 32, true);
    const localAt = v.getUint32(p + 42, true);
    const name = dec2.decode(bytes.subarray(p + 46, p + 46 + nameLen));
    p += 46 + nameLen + extraLen + commentLen;
    if (localAt + 30 > bytes.length || v.getUint32(localAt, true) !== 67324752) throw new Error("zip: broken entry");
    const dataAt = localAt + 30 + v.getUint16(localAt + 26, true) + v.getUint16(localAt + 28, true);
    if (name.endsWith("/")) continue;
    if (method !== 0) {
      compressed.push(name);
      continue;
    }
    if (dataAt + size > bytes.length) throw new Error("zip: truncated");
    files.push({ name, data: bytes.slice(dataAt, dataAt + size) });
  }
  return { files, compressed };
}

// src/cms.ts
var TSA_ROOT_KEYS = {
  "52c54ba340885605314daa1857c8763b94087d05c636092938d4e2d1818e99b5": "FreeTSA Root CA",
  "59df317bfa9f4f0ab7ca514d7772296aa2c765b87664d08b96e57399e364729c": "DigiCert Trusted Root G4"
};
var HASH_BY_OID = {
  "2.16.840.1.101.3.4.2.1": "SHA-256",
  "2.16.840.1.101.3.4.2.2": "SHA-384",
  "2.16.840.1.101.3.4.2.3": "SHA-512",
  "1.3.14.3.2.26": "SHA-1"
};
var RSA_SIG = { "1.2.840.113549.1.1.11": "SHA-256", "1.2.840.113549.1.1.12": "SHA-384", "1.2.840.113549.1.1.13": "SHA-512", "1.2.840.113549.1.1.5": "SHA-1" };
var ECDSA_SIG = { "1.2.840.10045.4.3.2": "SHA-256", "1.2.840.10045.4.3.3": "SHA-384", "1.2.840.10045.4.3.4": "SHA-512" };
var CURVES = { "1.2.840.10045.3.1.7": { name: "P-256", size: 32 }, "1.3.132.0.34": { name: "P-384", size: 48 }, "1.3.132.0.35": { name: "P-521", size: 66 } };
var OID_RSA = "1.2.840.113549.1.1.1";
var OID_EC = "1.2.840.10045.2.1";
var OID_MESSAGE_DIGEST = "1.2.840.113549.1.9.4";
var OID_CN = "2.5.4.3";
function parseCert(buf, t) {
  const [tbsT, algT, sigT] = children(buf, expect(t, TAG.SEQUENCE, "Certificate"));
  const tbs = children(buf, expect(tbsT, TAG.SEQUENCE, "TBSCertificate"));
  let i = 0;
  if (tbs[0].tag === 160) i++;
  const serial = content(buf, expect(tbs[i++], TAG.INTEGER, "serial"));
  i++;
  const issuer = tbs[i++].bytes;
  const validity = children(buf, expect(tbs[i++], TAG.SEQUENCE, "validity"));
  const subjectT = tbs[i++];
  const spki = expect(tbs[i++], TAG.SEQUENCE, "SubjectPublicKeyInfo").bytes;
  const bit = content(buf, expect(sigT, TAG.BIT_STRING, "signature"));
  const time = (v) => {
    const s = new TextDecoder().decode(content(buf, v));
    const m = v.tag === TAG.UTC_TIME ? /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(s) : /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(s);
    if (!m) return 0;
    const y = v.tag === TAG.UTC_TIME ? (Number(m[1]) < 50 ? 2e3 : 1900) + Number(m[1]) : Number(m[1]);
    return Date.UTC(y, Number(m[2]) - 1, Number(m[3]), Number(m[4]), Number(m[5]), Number(m[6]));
  };
  return {
    der: t.bytes,
    tbs: tbsT.bytes,
    sigAlg: oidToString(content(buf, expect(children(buf, expect(algT, TAG.SEQUENCE, "algorithm"))[0], TAG.OID, "algorithm"))),
    sig: bit.subarray(1),
    serial,
    issuer,
    subject: subjectT.bytes,
    spki,
    cn: commonName(buf, subjectT),
    notBefore: time(validity[0]),
    notAfter: time(validity[1])
  };
}
function commonName(buf, name) {
  for (const rdn of children(buf, name)) {
    for (const atv of children(buf, rdn)) {
      const [o, v] = children(buf, atv);
      if (o && v && oidToString(content(buf, o)) === OID_CN) return new TextDecoder().decode(content(buf, v));
    }
  }
  return null;
}
async function importSpki(spki, hash, kind) {
  const s = children(spki, readTlv(spki, 0));
  const alg = children(spki, s[0]);
  const keyOid = oidToString(content(spki, alg[0]));
  if (kind === "rsa") {
    if (keyOid !== OID_RSA) throw new Error("the key is not RSA");
    return { key: await crypto.subtle.importKey("spki", ab(spki), { name: "RSASSA-PKCS1-v1_5", hash }, false, ["verify"]), size: 0 };
  }
  if (keyOid !== OID_EC) throw new Error("the key is not EC");
  const curve = CURVES[oidToString(content(spki, alg[1]))];
  if (!curve) throw new Error("unsupported curve");
  return { key: await crypto.subtle.importKey("spki", ab(spki), { name: "ECDSA", namedCurve: curve.name }, false, ["verify"]), size: curve.size };
}
async function verifySig(spki, sigAlg, digestAlg, sig, data) {
  if (RSA_SIG[sigAlg] || sigAlg === OID_RSA && digestAlg && HASH_BY_OID[digestAlg]) {
    const hash = RSA_SIG[sigAlg] ?? HASH_BY_OID[digestAlg];
    const { key } = await importSpki(spki, hash, "rsa");
    return crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, ab(sig), ab(data));
  }
  if (ECDSA_SIG[sigAlg]) {
    const hash = ECDSA_SIG[sigAlg];
    const { key, size } = await importSpki(spki, hash, "ecdsa");
    return crypto.subtle.verify({ name: "ECDSA", hash }, key, ab(ecdsaDerToP1363(sig, size)), ab(data));
  }
  throw new Error(`unsupported signature algorithm ${sigAlg}`);
}
async function verifyTimeStampSignature(der2) {
  const top = children(der2, expect(readTlv(der2, 0), TAG.SEQUENCE, "TimeStampResp"));
  const token = top[1];
  if (!token) return { ok: false, signer: null, root: null, detail: "no token" };
  const ci = children(der2, expect(token, TAG.SEQUENCE, "ContentInfo"));
  if (oidToString(content(der2, ci[0])) !== OID_SIGNED_DATA) return { ok: false, signer: null, root: null, detail: "not signed data" };
  const sd = children(der2, expect(children(der2, expect(ci[1], 160, "[0]"))[0], TAG.SEQUENCE, "SignedData"));
  const encap = children(der2, expect(sd[2], TAG.SEQUENCE, "encapContentInfo"));
  if (oidToString(content(der2, encap[0])) !== OID_TST_INFO) return { ok: false, signer: null, root: null, detail: "not a time-stamp token" };
  const eContent = content(der2, expect(children(der2, expect(encap[1], 160, "eContent"))[0], TAG.OCTET_STRING, "eContent"));
  const certs = [];
  let signerInfos;
  for (const part of sd.slice(3)) {
    if (part.tag === 160) {
      for (const c of children(der2, part)) if (c.tag === TAG.SEQUENCE) certs.push(parseCert(der2, c));
    }
    if (part.tag === TAG.SET) signerInfos = part;
  }
  if (!signerInfos) return { ok: false, signer: null, root: null, detail: "no signer" };
  const si = children(der2, expect(children(der2, signerInfos)[0], TAG.SEQUENCE, "SignerInfo"));
  const sid = si[1];
  const digestAlg = oidToString(content(der2, children(der2, expect(si[2], TAG.SEQUENCE, "digestAlgorithm"))[0]));
  const hash = HASH_BY_OID[digestAlg];
  if (!hash) return { ok: false, signer: null, root: null, detail: "unsupported digest" };
  const attrsT = si[3];
  if (attrsT.tag !== 160) return { ok: false, signer: null, root: null, detail: "no signed attributes" };
  let messageDigest = null;
  for (const attr of children(der2, attrsT)) {
    const [o, vals] = children(der2, attr);
    if (o && vals && oidToString(content(der2, o)) === OID_MESSAGE_DIGEST) messageDigest = content(der2, children(der2, vals)[0]);
  }
  const actual = new Uint8Array(await crypto.subtle.digest(hash, ab(eContent)));
  if (!messageDigest || !equalBytes(messageDigest, actual)) return { ok: false, signer: null, root: null, detail: "the signed digest does not match the time stamp" };
  const sigAlg = oidToString(content(der2, children(der2, expect(si[4], TAG.SEQUENCE, "signatureAlgorithm"))[0]));
  const signature = content(der2, expect(si[5], TAG.OCTET_STRING, "signature"));
  const signedAttrs = new Uint8Array(attrsT.bytes);
  signedAttrs[0] = 49;
  let signer;
  if (sid.tag === TAG.SEQUENCE) {
    const [, serialT] = children(der2, sid);
    if (serialT) signer = certs.find((c) => sameInteger(c.serial, content(der2, serialT)));
  }
  const candidates = signer ? [signer] : certs;
  let found = null;
  for (const c of candidates) {
    try {
      if (await verifySig(c.spki, sigAlg, digestAlg, signature, signedAttrs)) {
        found = c;
        break;
      }
    } catch {
    }
  }
  if (!found) return { ok: false, signer: null, root: null, detail: "the signature does not match the certificate" };
  let cur = found;
  for (let depth = 0; depth < 6; depth++) {
    const pin = TSA_ROOT_KEYS[toHex(await sha256(cur.spki))];
    if (pin) return { ok: true, signer: found.cn, root: pin, detail: `chain ends at ${pin}` };
    const issuer = certs.find((c) => c !== cur && equalBytes(c.subject, cur.issuer));
    if (!issuer) break;
    const tbs = cur.tbs;
    let okLink = false;
    try {
      okLink = await verifySig(issuer.spki, cur.sigAlg, null, cur.sig, tbs);
    } catch {
      okLink = false;
    }
    if (!okLink) return { ok: false, signer: found.cn, root: null, detail: "a certificate in the chain is not signed by its issuer" };
    cur = issuer;
  }
  return { ok: false, signer: found.cn, root: null, detail: "the certificate chain does not end at a known time-stamp authority" };
}

// src/check.ts
var PROOF_FORMAT = "pactograph-proof/1";
var dec = new TextDecoder();
var readable = (ms) => new Date(ms).toUTCString().replace("GMT", "UTC");
function readProofInput(bytes) {
  let files = /* @__PURE__ */ new Map();
  let proofJson;
  try {
    if (bytes[0] === 80 && bytes[1] === 75) {
      const z = unzip(bytes);
      files = new Map(z.files.map((f) => [f.name, f.data]));
      const pj = [...files.entries()].filter(([n]) => n === "proof.json" || n.endsWith("/proof.json")).sort((x, y) => x[0].length - y[0].length)[0];
      if (!pj) return { error: "This zip has no proof.json, so it is not a Pactograph proof file." };
      const prefix = pj[0].slice(0, pj[0].length - "proof.json".length);
      if (prefix) files = new Map([...files.entries()].filter(([n]) => n.startsWith(prefix)).map(([n, d]) => [n.slice(prefix.length), d]));
      proofJson = JSON.parse(dec.decode(pj[1]));
    } else {
      proofJson = JSON.parse(dec.decode(bytes));
    }
  } catch {
    return { error: "This is not a Pactograph proof file (proof.json or the proof .zip)." };
  }
  return { proofJson, files };
}
async function checkProofInput(input, opts) {
  const { proofJson, files } = input;
  if (proofJson?.format !== PROOF_FORMAT || !Array.isArray(proofJson.stages) || proofJson.stages.length === 0 || proofJson.stages.length > 4) {
    return { ok: false, error: "This is not a Pactograph proof file (proof.json or the proof .zip)." };
  }
  const stages = [];
  for (const s of proofJson.stages) {
    if (s.stage !== "sent" && s.stage !== "signed" || !s.fingerprint || !HEX64.test(s.fingerprint) || !s.salt || !HEX64.test(s.salt)) {
      return { ok: false, error: "This proof file is damaged: a fingerprint or its secret value is missing." };
    }
    stages.push(await checkStage(s, files, opts));
  }
  let pdf = null;
  if (opts.pdfSha256) pdf = stages.find((s) => s.fingerprint === opts.pdfSha256)?.stage ?? "none";
  return { ok: true, format: proofJson.format, title: typeof proofJson.agreement?.title === "string" ? proofJson.agreement.title.slice(0, 200) : null, pdf, stages };
}
async function checkStage(s, files, opts) {
  const fp = fromHex(s.fingerprint);
  const leaf = await sha256(new Uint8Array([...fp, ...fromHex(s.salt)]));
  const root = s.root && HEX64.test(s.root) ? fromHex(s.root) : null;
  const path = isPath(s.path) ? s.path : null;
  const pathOk = !!root && !!path && await pathReachesRoot(leaf, path, root);
  const out = {
    stage: s.stage,
    fingerprint: s.fingerprint,
    root: s.root ?? null,
    batchedAt: typeof s.batchedAt === "string" ? s.batchedAt : null,
    path: !root ? "pending" : pathOk ? "ok" : "fail",
    bitcoin: { status: "missing", blockHeight: null, blockTime: null, calendars: [], explorers: [], detail: "No OpenTimestamps file for this copy." },
    timestamps: [],
    log: { status: "missing", logIndex: null, integratedTime: null, url: null, detail: "No Sigstore entry for this copy." },
    held: "unknown",
    deletedAt: null
  };
  const otsName = s.bitcoin?.file ?? [...files.keys()].find((n) => n.endsWith(".ots") && (s.file ? n === `${s.file}.ots` : true));
  const ots = otsName ? files.get(otsName) : void 0;
  if (!ots && s.bitcoin?.file) out.bitcoin = { ...out.bitcoin, detail: `OpenTimestamps file not given: drop the proof .zip or the whole evidence pack, which hold ${s.bitcoin.file}.` };
  if (ots) {
    try {
      const { fileSha256, node } = await readDetachedFile(ots);
      if (toHex(fileSha256) !== s.fingerprint) {
        out.bitcoin = { ...out.bitcoin, status: "fail", detail: "The OpenTimestamps file is for a different file." };
      } else if (root && !passesThrough(node, root)) {
        out.bitcoin = { ...out.bitcoin, status: "fail", detail: "The OpenTimestamps file does not lead through the combined fingerprint." };
      } else {
        const atts = attestationsOf(node);
        const calendars = [...new Set(atts.flatMap((a) => a.att.kind === "pending" ? [new URL(a.att.uri).host] : []))];
        const onBitcoin = atts.flatMap((a) => a.att.kind === "bitcoin" ? [{ height: a.att.height, merkleRoot: toHex(a.msg.slice().reverse()) }] : []).sort((a, b) => a.height - b.height);
        if (onBitcoin.length === 0) {
          out.bitcoin = { ...out.bitcoin, status: "pending", calendars, detail: "Being recorded on Bitcoin (this takes a few hours). The calendars have promised to record it." };
        } else {
          const best = onBitcoin[0];
          const explorers = await opts.confirmBlock(best.height, best.merkleRoot).catch(() => []);
          const contradicted = explorers.some((e) => e.answered && !e.ok);
          const confirmed = explorers.filter((e) => e.ok);
          const time = confirmed.find((e) => e.time)?.time ?? null;
          out.bitcoin = {
            status: contradicted ? "fail" : confirmed.length > 0 ? "ok" : "pending",
            blockHeight: best.height,
            blockTime: time ? new Date(time).toISOString() : null,
            calendars,
            explorers: explorers.map((e) => ({ name: e.name, ok: e.ok, url: e.url })),
            detail: contradicted ? `Bitcoin block ${best.height} does not hold this proof.` : confirmed.length > 0 ? `Recorded on Bitcoin in block ${best.height}${time ? ` on ${readable(time)}` : ""}, confirmed with ${confirmed.map((e) => e.name).join(" and ")}.` : `Recorded on Bitcoin in block ${best.height}; the public explorers could not be reached just now to confirm it.`
          };
        }
      }
    } catch (err) {
      out.bitcoin = { ...out.bitcoin, status: "fail", detail: `The OpenTimestamps file cannot be read (${err.message}).` };
    }
  }
  for (const t of s.timestamps ?? []) {
    const authority = typeof t.authority === "string" ? t.authority.slice(0, 80) : "Time-stamp authority";
    const der2 = t.file ? files.get(t.file) : void 0;
    if (!der2) {
      const detail = t.file ? "Time-stamp file not given: drop the proof .zip or the whole evidence pack, which hold it." : "Not in this proof file yet.";
      out.timestamps.push({ authority, status: "missing", time: null, signature: "missing", signer: null, detail });
      continue;
    }
    try {
      const info = readTimeStampResponse(der2);
      if (!root || info.hashedMessage !== toHex(root)) {
        out.timestamps.push({ authority, status: "fail", time: null, signature: "missing", signer: null, detail: "This time stamp is for something else." });
        continue;
      }
      const sig = await verifyTimeStampSignature(der2).catch((err) => ({ ok: false, signer: null, detail: err.message }));
      out.timestamps.push({
        authority,
        status: sig.ok ? "ok" : "fail",
        time: new Date(info.genTime).toISOString(),
        signature: sig.ok ? "ok" : "fail",
        signer: sig.signer,
        detail: sig.ok ? `Signed by ${sig.signer ?? authority} for the combined fingerprint at ${readable(info.genTime)}.` : `The time stamp's signature does not check out (${sig.detail}).`
      });
    } catch (err) {
      out.timestamps.push({ authority, status: "fail", time: null, signature: "fail", signer: null, detail: `This time stamp cannot be read (${err.message}).` });
    }
  }
  const logName = s.log?.file ?? void 0;
  const logBytes = logName ? files.get(logName) : void 0;
  if (!logBytes && logName) out.log = { ...out.log, detail: "Sigstore entry not given: drop the proof .zip or the whole evidence pack, which hold it." };
  if (logBytes && root) {
    try {
      const entry = await acceptRekorEntry(JSON.parse(dec.decode(logBytes)), root);
      const signed = await rekorSignatureOk(entry, root);
      const ours = !!entry.publicKeyPem && PACTOGRAPH_LOG_KEYS.some((k) => samePublicKey(k, entry.publicKeyPem));
      out.log = signed ? { status: "ok", logIndex: entry.logIndex, integratedTime: new Date(entry.integratedTime * 1e3).toISOString(), url: rekorSearchUrl(entry.logIndex), detail: `Entry ${entry.logIndex} in the Sigstore public log records the combined fingerprint, added ${readable(entry.integratedTime * 1e3)}${ours ? ", signed with Pactograph's published log key" : ""}.` } : { status: "fail", logIndex: entry.logIndex, integratedTime: null, url: rekorSearchUrl(entry.logIndex), detail: "The log entry's signature does not check out." };
    } catch (err) {
      out.log = { status: "fail", logIndex: null, integratedTime: null, url: null, detail: `The log entry does not match (${err.message}).` };
    }
  }
  const held = await opts.held(s.fingerprint, s.salt).catch(() => null);
  if (held) {
    out.held = held.held;
    out.deletedAt = held.deletedAt;
  }
  return out;
}
function passesThrough(node, root) {
  const stack = [node];
  while (stack.length) {
    const n = stack.pop();
    if (n.msg.length === root.length && toHex(n.msg) === toHex(root)) return true;
    for (const o of n.ops) stack.push(o.node);
  }
  return false;
}

// src/explorers.ts
var EXPLORERS = [
  { name: "blockstream.info", api: "https://blockstream.info/api", page: "https://blockstream.info/block/" },
  { name: "mempool.space", api: "https://mempool.space/api", page: "https://mempool.space/block/" }
];
async function blockInfo(height, api, f = fetch) {
  const h = await f(`${api}/block-height/${height}`, { signal: AbortSignal.timeout(15e3) });
  const hash = (await h.text()).trim();
  if (!h.ok || !/^[0-9a-f]{64}$/.test(hash)) throw new Error(`${api}: no block at height ${height}`);
  const b = await f(`${api}/block/${hash}`, { signal: AbortSignal.timeout(15e3) });
  const j = await b.json();
  if (typeof j.timestamp !== "number" || typeof j.merkle_root !== "string" || j.height !== height) throw new Error(`${api}: bad block`);
  return { hash, time: j.timestamp * 1e3, merkleRoot: j.merkle_root };
}
function confirmWithExplorers(height, merkleRoot, f = fetch) {
  return Promise.all(
    EXPLORERS.map(async (e) => {
      try {
        const info = await blockInfo(height, e.api, f);
        return { name: e.name, ok: info.merkleRoot === merkleRoot, answered: true, url: `${e.page}${info.hash}`, time: info.time };
      } catch {
        return { name: e.name, ok: false, answered: false, url: null, time: null };
      }
    })
  );
}

// src/record.ts
function stepHashInput(e) {
  return JSON.stringify([
    "pactograph:event:v1",
    e.prev_hash ?? "",
    e.agreement_id,
    e.workspace_id,
    e.seq,
    e.signer_id ?? null,
    e.actor,
    e.type,
    e.at,
    e.ip ?? null,
    e.user_agent ?? null,
    e.device ?? null,
    e.country ?? null,
    e.city ?? null,
    e.detail ?? null
  ]);
}
async function stepHash(e) {
  return toHex(await sha256(utf8(stepHashInput(e))));
}
async function checkRecord(json) {
  const r = json;
  if (!r || r.format !== "pactograph-record/1" || !Array.isArray(r.steps) || r.steps.length === 0) return { state: "unreadable", detail: "This is not a Pactograph record." };
  const steps = [...r.steps].sort((a, b) => a.seq - b.seq);
  let prev = null;
  for (let i = 0; i < steps.length; i++) {
    const s = steps[i];
    if (s.seq !== i + 1) return { state: "broken", steps: steps.length, brokenAt: s.seq, reason: "seq", detail: `A step is missing before step ${s.seq}.` };
    if ((s.prev_hash ?? null) !== prev) return { state: "broken", steps: steps.length, brokenAt: s.seq, reason: "prev_hash", detail: `Step ${s.seq} does not follow from the step before it.` };
    if (await stepHash(s) !== s.hash) return { state: "broken", steps: steps.length, brokenAt: s.seq, reason: "hash", detail: `Step ${s.seq} was changed after it was recorded.` };
    prev = s.hash;
  }
  return { state: "intact", steps: steps.length, head: prev, detail: `All ${steps.length} steps are intact, each following from the one before it.` };
}

// src/access.ts
function accessHashInput(e) {
  return JSON.stringify([
    "pactograph:access:v1",
    e.prev_hash ?? "",
    e.agreement_id,
    e.workspace_id,
    e.seq,
    e.at,
    e.action,
    e.file,
    e.via,
    e.who_kind,
    e.who_id ?? null,
    e.who_name ?? null,
    e.who_email ?? null,
    e.key_id ?? null,
    e.key_name ?? null,
    e.reason ?? null,
    e.reference ?? null,
    e.held_until ?? null,
    e.ip ?? null,
    e.user_agent ?? null,
    e.device ?? null,
    e.country ?? null,
    e.city ?? null
  ]);
}
async function checkAccess(json) {
  const a = json;
  if (!a || a.format !== "pactograph-access/1" || !Array.isArray(a.entries)) return { state: "unreadable", detail: "This is not a Pactograph access history." };
  const rows = [...a.entries].sort((x, y) => x.seq - y.seq);
  let prev = null;
  for (let i = 0; i < rows.length; i++) {
    const r = rows[i];
    if (r.seq !== i + 1 || (r.prev_hash ?? null) !== prev || toHex(await sha256(utf8(accessHashInput(r)))) !== r.hash) {
      return { state: "broken", entries: rows.length, brokenAt: r.seq, detail: `Entry ${r.seq} of the access history does not follow from the one before it, or was changed.` };
    }
    prev = r.hash;
  }
  return { state: "intact", entries: rows.length, head: prev, detail: rows.length ? `All ${rows.length} entries of the access history are intact, each following from the one before it.` : "No one had opened or downloaded the files when this pack was made." };
}

// src/seal.ts
var OID_SIGNED_DATA2 = "1.2.840.113549.1.7.2";
var OID_MESSAGE_DIGEST2 = "1.2.840.113549.1.9.4";
var OID_SIGNING_TIME = "1.2.840.113549.1.9.5";
function latin1(b) {
  let out = "";
  for (let i = 0; i < b.length; i += 32768) out += String.fromCharCode(...b.subarray(i, i + 32768));
  return out;
}
function lastIndexOf(hay, needle) {
  outer: for (let i = hay.length - needle.length; i >= 0; i--) {
    for (let j = 0; j < needle.length; j++) if (hay[i + j] !== needle[j]) continue outer;
    return i;
  }
  return -1;
}
async function certFingerprints(pems) {
  const out = [];
  for (const pem of pems) {
    for (const m of pem.matchAll(/-----BEGIN CERTIFICATE-----([\s\S]+?)-----END CERTIFICATE-----/g)) out.push(toHex(await sha256(fromBase64(m[1].replace(/\s+/g, "")))));
  }
  return out;
}
async function checkPdfSeal(pdf, knownCertSha256 = []) {
  const none = { state: "none", signer: null, signedAt: null, certSha256: null, known: null, detail: "This PDF has no seal." };
  const at = lastIndexOf(pdf, new TextEncoder().encode("/ByteRange"));
  if (at < 0) return none;
  const window = latin1(pdf.subarray(at, Math.min(pdf.length, at + 200)));
  const m = /^\/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]/.exec(window);
  if (!m) return { ...none, state: "broken", detail: "The seal cannot be read." };
  const [a, b, c, d] = [m[1], m[2], m[3], m[4]].map(Number);
  if (a + b > c || c + d > pdf.length || pdf[a + b] !== 60 || pdf[c - 1] !== 62) return { ...none, state: "broken", detail: "The file does not match its seal: its parts have moved." };
  const hex = latin1(pdf.subarray(a + b + 1, c - 1)).replace(/\s+/g, "");
  if (!/^[0-9a-fA-F]*$/.test(hex) || hex.length < 4) return { ...none, state: "broken", detail: "The seal cannot be read." };
  const padded = new Uint8Array(hex.length / 2);
  for (let i = 0; i < padded.length; i++) padded[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  try {
    const top = readTlv(padded, 0);
    const cms = padded.subarray(0, top.end);
    const ci = children(cms, expect(readTlv(cms, 0), TAG.SEQUENCE, "ContentInfo"));
    if (oidToString(content(cms, ci[0])) !== OID_SIGNED_DATA2) throw new Error("not signed data");
    const sd = children(cms, expect(children(cms, expect(ci[1], 160, "[0]"))[0], TAG.SEQUENCE, "SignedData"));
    const certs = [];
    let signerInfos;
    for (const part of sd.slice(3)) {
      if (part.tag === 160) {
        for (const x of children(cms, part)) if (x.tag === TAG.SEQUENCE) certs.push(parseCert(cms, x));
      }
      if (part.tag === TAG.SET) signerInfos = part;
    }
    if (!signerInfos || certs.length === 0) throw new Error("no signer");
    const si = children(cms, expect(children(cms, signerInfos)[0], TAG.SEQUENCE, "SignerInfo"));
    const digestAlg = oidToString(content(cms, children(cms, expect(si[2], TAG.SEQUENCE, "digestAlgorithm"))[0]));
    const hash = HASH_BY_OID[digestAlg];
    if (!hash) throw new Error("unsupported digest");
    const attrsT = expect(si[3], 160, "signed attributes");
    let messageDigest = null;
    let signedAt = null;
    for (const attr of children(cms, attrsT)) {
      const [o, vals] = children(cms, attr);
      if (!o || !vals) continue;
      const id = oidToString(content(cms, o));
      const v = children(cms, vals)[0];
      if (id === OID_MESSAGE_DIGEST2 && v) messageDigest = content(cms, v);
      if (id === OID_SIGNING_TIME && v) signedAt = parseTime(v, cms);
    }
    const signed = concat(pdf.subarray(a, a + b), pdf.subarray(c, c + d));
    const actual = new Uint8Array(await crypto.subtle.digest(hash, ab(signed)));
    if (!messageDigest || !equalBytes(messageDigest, actual)) return { state: "broken", signer: null, signedAt, certSha256: null, known: null, detail: "The file does not match its seal: it was changed after it was sealed." };
    const sigAlg = oidToString(content(cms, children(cms, expect(si[4], TAG.SEQUENCE, "signatureAlgorithm"))[0]));
    const signature = content(cms, expect(si[5], TAG.OCTET_STRING, "signature"));
    const attrs = new Uint8Array(attrsT.bytes);
    attrs[0] = 49;
    let cert = null;
    for (const x of certs) {
      if (await verifySig(x.spki, sigAlg, digestAlg, signature, attrs).catch(() => false)) {
        cert = x;
        break;
      }
    }
    if (!cert) return { state: "broken", signer: null, signedAt, certSha256: null, known: null, detail: "The seal's signature does not match its certificate." };
    const certSha256 = toHex(await sha256(cert.der));
    const known = knownCertSha256.length ? knownCertSha256.includes(certSha256) : null;
    const who = cert.cn ?? "an unnamed certificate";
    const whenText = signedAt ? ` on ${new Date(signedAt).toUTCString().replace("GMT", "UTC")}` : "";
    if (a !== 0 || c + d !== pdf.length) {
      return { state: "changed", signer: cert.cn, signedAt, certSha256, known, detail: `The sealed part checks out (sealed by ${who}${whenText}), but something was added to the file after it was sealed.` };
    }
    return {
      state: "ok",
      signer: cert.cn,
      signedAt,
      certSha256,
      known,
      detail: known === false ? `Sealed by ${who}${whenText}, which is not one of Pactograph's seal certificates.` : `Sealed by ${who}${whenText}; the file has not changed since it was sealed.`
    };
  } catch (err) {
    return { ...none, state: "broken", detail: `The seal cannot be read (${err.message}).` };
  }
}

// src/version.ts
var CHECKER_VERSION = "1.2.3";
var CHECKER_REPO = "https://github.com/adoistic/pactograph-checker";
var CHECKER_COMMIT = /^[0-9a-f]{7,40}$/.test("") ? "" : null;
function checkerSourceUrl(commit = CHECKER_COMMIT) {
  return commit ? `${CHECKER_REPO}/commit/${commit}` : `${CHECKER_REPO}/releases/tag/v${CHECKER_VERSION}`;
}

// src/checker.ts
var isPdf = (b) => b[0] === 37 && b[1] === 80 && b[2] === 68 && b[3] === 70;
var isZip = (b) => b[0] === 80 && b[1] === 75;
var readable2 = (iso) => new Date(iso).toUTCString().replace("GMT", "UTC");
async function checkFiles(files, opts = {}) {
  const commit = opts.commit ?? CHECKER_COMMIT;
  const report = {
    checker: { version: CHECKER_VERSION, commit, source: checkerSourceUrl(commit) },
    proof: false,
    error: null,
    title: null,
    pdfs: [],
    stages: [],
    record: null,
    access: null,
    summary: { state: "incomplete", text: "" }
  };
  const pdfs = [];
  let proof = null;
  let record = null;
  let access = null;
  const loose = /* @__PURE__ */ new Map();
  for (const f of files) {
    if (isPdf(f.bytes)) {
      pdfs.push({ ...f, from: "given" });
    } else if (isZip(f.bytes)) {
      try {
        for (const z of unzip(f.bytes).files) {
          const base = z.name.split("/").pop();
          if (/\.pdf$/i.test(base) && base !== "certificate.pdf" && isPdf(z.data)) pdfs.push({ name: base, bytes: z.data, from: "pack" });
          if (/(^|\/)record\/record\.json$/.test(z.name)) record = JSON.parse(new TextDecoder().decode(z.data));
          if (/(^|\/)access\/access\.json$/.test(z.name)) access = JSON.parse(new TextDecoder().decode(z.data));
        }
      } catch {
      }
      const p = readProofInput(f.bytes);
      if (!("error" in p)) proof = p;
      else if (!report.error) report.error = `${f.name}: ${p.error}`;
    } else if (/access\.json$/i.test(f.name)) {
      try {
        access = JSON.parse(new TextDecoder().decode(f.bytes));
      } catch {
        report.error = `${f.name}: not a Pactograph access history`;
      }
    } else if (/record\.json$/i.test(f.name)) {
      try {
        record = JSON.parse(new TextDecoder().decode(f.bytes));
      } catch {
        report.error = `${f.name}: not a Pactograph record`;
      }
    } else if (/\.json$/i.test(f.name) && f.bytes[0] === 123 && !/sigstore-entry\.json$/i.test(f.name)) {
      const p = readProofInput(f.bytes);
      if (!("error" in p)) proof = { proofJson: p.proofJson, files: new Map([...proof?.files ?? [], ...p.files]) };
      else report.error = `${f.name}: ${p.error}`;
    } else {
      loose.set(f.name, f.bytes);
    }
  }
  if (proof && loose.size) {
    for (const [n, d] of loose) if (!proof.files.has(n)) proof.files.set(n, d);
  }
  const known = await certFingerprints(PACTOGRAPH_SEAL_CERTS);
  const online = opts.online !== false;
  if (proof) {
    const result = await checkProofInput(proof, {
      pdfSha256: null,
      confirmBlock: (height, merkleRoot) => online ? confirmWithExplorers(height, merkleRoot, opts.fetch) : Promise.resolve([]),
      held: async () => null
    });
    if (result.ok) {
      report.proof = true;
      report.title = result.title;
      report.stages = result.stages;
    } else {
      report.error = result.error;
    }
  }
  for (const f of pdfs) {
    const sha = toHex(await sha256(f.bytes));
    const seen = report.pdfs.find((p) => p.sha256 === sha);
    if (seen) {
      if (f.from === "given") Object.assign(seen, { from: "given", name: f.name });
      continue;
    }
    const stage = report.stages.find((s) => s.fingerprint === sha)?.stage ?? null;
    report.pdfs.push({ name: f.name, sha256: sha, stage, seal: await checkPdfSeal(f.bytes, known), from: f.from });
  }
  if (record) report.record = await checkRecord(record);
  if (access) report.access = await checkAccess(access);
  report.summary = summarise(report);
  return report;
}
function summarise(r) {
  if (!r.proof) return { state: "incomplete", text: r.error ?? "Add the proof file (proof.json, the proof .zip or the evidence pack) to check the PDF against the outside records." };
  if (r.pdfs.length === 0) return { state: "incomplete", text: "Add the PDF too, to check that it is the file in this proof." };
  const given = r.pdfs.filter((p) => p.from === "given");
  const judged = given.length ? given : r.pdfs;
  const stranger = judged.find((p) => !p.stage);
  if (stranger) {
    const which2 = judged.length === 1 ? "The PDF" : stranger.name;
    return { state: "no_match", text: `Does not match. ${which2} is not the file in this proof: it has been changed, or it is a different file.` };
  }
  const main = r.stages.find((s) => s.stage === "signed" && judged.some((p) => p.sha256 === s.fingerprint)) ?? r.stages.find((s) => judged.some((p) => p.sha256 === s.fingerprint));
  if (main.path === "pending") {
    return { state: "incomplete", text: "The PDF is the file in this proof, but its fingerprint has not been combined into a batch yet (this happens every few minutes). Download the proof file or the evidence pack again later to check it against the outside records." };
  }
  if (main.path !== "ok") return { state: "no_match", text: "Does not match. The proof file does not lead from this PDF to the records it names." };
  const times = [
    ...main.bitcoin.status === "ok" && main.bitcoin.blockTime ? [main.bitcoin.blockTime] : [],
    ...main.timestamps.filter((t) => t.status === "ok" && t.time).map((t) => t.time),
    ...main.log.status === "ok" && main.log.integratedTime ? [main.log.integratedTime] : []
  ].sort();
  if (times.length === 0) return { state: "incomplete", text: "The PDF matches the proof file, but none of its outside records could be confirmed yet." };
  const which = main.stage === "signed" ? "This signed PDF" : "This PDF (the original, as sent for signing)";
  return { state: "unaltered", text: `${which} is unaltered since it was recorded on ${readable2(times[0])}.` };
}
export {
  CHECKER_COMMIT,
  CHECKER_REPO,
  CHECKER_VERSION,
  EXPLORERS,
  PACTOGRAPH_LOG_KEYS,
  PACTOGRAPH_SEAL_CERTS,
  PROOF_FORMAT,
  TSA_ROOT_KEYS,
  acceptRekorEntry,
  accessHashInput,
  attestationsOf,
  buildLevels,
  certFingerprints,
  checkAccess,
  checkFiles,
  checkPdfSeal,
  checkProofInput,
  checkRecord,
  checkerSourceUrl,
  confirmWithExplorers,
  fromHex,
  leafHash,
  parseTimestamp,
  pathFor,
  pathReachesRoot,
  readDetachedFile,
  readProofInput,
  readTimeStampResponse,
  rekorSearchUrl,
  rekorSignatureOk,
  ripemd160,
  rootFromPath,
  sha256,
  stepHash,
  stepHashInput,
  toHex,
  unzip,
  verifyTimeStampSignature,
  zip
};
