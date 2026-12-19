// The OpenTimestamps format (https://opentimestamps.org, python-opentimestamps' core/serialize.py and timestamp.py):
// enough of it to read calendar answers, merge them, ask calendars for the Bitcoin upgrade, and write standard
// detached .ots files that `ots verify` and the opentimestamps.org verifier accept.
//
// A timestamp is a tree. Each node has a message (bytes); its children are operations on that message (append,
// prepend, sha256 …) leading to more nodes, and attestations (a calendar's promise, or a Bitcoin block header). On the
// wire: a node is a list of items, every item but the last preceded by 0xff; an item is 0x00 + attestation, or an
// operation's tag (+ its argument for append/prepend) followed by the child node.
import { compareBytes, concat, equalBytes, ripemd160, sha1, sha256, toHex, utf8 } from './bytes';

export const OP_SHA1 = 0x02;
export const OP_RIPEMD160 = 0x03;
export const OP_SHA256 = 0x08;
export const OP_APPEND = 0xf0;
export const OP_PREPEND = 0xf1;
export const OP_REVERSE = 0xf2;
export const OP_HEXLIFY = 0xf3;

export const TAG_PENDING = new Uint8Array([0x83, 0xdf, 0xe3, 0x0d, 0x2e, 0xf9, 0x0c, 0x8e]);
export const TAG_BITCOIN = new Uint8Array([0x05, 0x88, 0x96, 0x0d, 0x73, 0xd7, 0x19, 0x01]);
export const TAG_LITECOIN = new Uint8Array([0x06, 0x86, 0x9a, 0x0d, 0x73, 0xd7, 0x1b, 0x45]);

/** The detached timestamp file's header (31 bytes), then major version 1. */
export const HEADER_MAGIC = new Uint8Array([
  0x00, 0x4f, 0x70, 0x65, 0x6e, 0x54, 0x69, 0x6d, 0x65, 0x73, 0x74, 0x61, 0x6d, 0x70, 0x73, 0x00, 0x00, 0x50, 0x72, 0x6f, 0x6f, 0x66, 0x00, 0xbf, 0x89, 0xe2, 0xe8,
  0x84, 0xe8, 0x92, 0x94,
]);

const MAX_ARG = 4096;
const MAX_PAYLOAD = 8192;
const MAX_DEPTH = 256;

export type Op = { tag: number; arg?: Uint8Array };
export type Attestation = { tag: Uint8Array; payload: Uint8Array };
export type TsNode = { msg: Uint8Array; attestations: Attestation[]; ops: { op: Op; node: TsNode }[] };

export type ReadAttestation =
  | { kind: 'pending'; uri: string }
  | { kind: 'bitcoin'; height: number }
  | { kind: 'litecoin'; height: number }
  | { kind: 'unknown'; tag: string };

// ───────────── reading and writing bytes ─────────────

export class Reader {
  pos = 0;
  constructor(public buf: Uint8Array) {}
  byte(): number {
    if (this.pos >= this.buf.length) throw new Error('ots: truncated');
    return this.buf[this.pos++]!;
  }
  bytes(n: number): Uint8Array {
    if (this.pos + n > this.buf.length) throw new Error('ots: truncated');
    const out = this.buf.slice(this.pos, this.pos + n);
    this.pos += n;
    return out;
  }
  varuint(): number {
    let value = 0;
    let shift = 0;
    for (;;) {
      const b = this.byte();
      value += (b & 0x7f) * 2 ** shift;
      if (!(b & 0x80)) break;
      shift += 7;
      if (shift > 49) throw new Error('ots: varuint too large');
    }
    return value;
  }
  varbytes(max: number): Uint8Array {
    const n = this.varuint();
    if (n > max) throw new Error('ots: too long');
    return this.bytes(n);
  }
  get done(): boolean {
    return this.pos >= this.buf.length;
  }
}

export class Writer {
  parts: number[] = [];
  byte(b: number): void {
    this.parts.push(b & 0xff);
  }
  bytes(b: Uint8Array): void {
    for (const x of b) this.parts.push(x);
  }
  varuint(n: number): void {
    if (n === 0) {
      this.parts.push(0);
      return;
    }
    let v = n;
    while (v > 0) {
      let b = v % 128;
      v = Math.floor(v / 128);
      if (v > 0) b |= 0x80;
      this.parts.push(b);
    }
  }
  varbytes(b: Uint8Array): void {
    this.varuint(b.length);
    this.bytes(b);
  }
  out(): Uint8Array {
    return new Uint8Array(this.parts);
  }
}

// ───────────── operations ─────────────

export async function applyOp(op: Op, msg: Uint8Array): Promise<Uint8Array> {
  switch (op.tag) {
    case OP_SHA256:
      return sha256(msg);
    case OP_SHA1:
      return sha1(msg);
    case OP_RIPEMD160:
      return ripemd160(msg);
    case OP_APPEND:
      return concat(msg, op.arg!);
    case OP_PREPEND:
      return concat(op.arg!, msg);
    case OP_REVERSE:
      return msg.slice().reverse();
    case OP_HEXLIFY:
      return utf8(toHex(msg));
    default:
      throw new Error(`ots: unsupported operation 0x${op.tag.toString(16)}`);
  }
}

function readOp(r: Reader, tag: number): Op {
  if (tag === OP_APPEND || tag === OP_PREPEND) {
    const arg = r.varbytes(MAX_ARG);
    if (arg.length === 0) throw new Error('ots: empty argument');
    return { tag, arg };
  }
  if (tag === OP_SHA256 || tag === OP_SHA1 || tag === OP_RIPEMD160 || tag === OP_REVERSE || tag === OP_HEXLIFY) return { tag };
  throw new Error(`ots: unknown operation 0x${tag.toString(16)}`);
}

function writeOp(w: Writer, op: Op): void {
  w.byte(op.tag);
  if (op.arg) w.varbytes(op.arg);
}

const sameOp = (a: Op, b: Op) => a.tag === b.tag && (!a.arg ? !b.arg : !!b.arg && equalBytes(a.arg, b.arg));
const compareOps = (a: Op, b: Op) => (a.tag !== b.tag ? a.tag - b.tag : compareBytes(a.arg ?? new Uint8Array(), b.arg ?? new Uint8Array()));

// ───────────── attestations ─────────────

function readAttestationRaw(r: Reader): Attestation {
  const tag = r.bytes(8);
  const payload = r.varbytes(MAX_PAYLOAD);
  return { tag, payload };
}

function writeAttestation(w: Writer, a: Attestation): void {
  w.bytes(a.tag);
  w.varbytes(a.payload);
}

export function readAttestation(a: Attestation): ReadAttestation {
  const r = new Reader(a.payload);
  if (equalBytes(a.tag, TAG_PENDING)) {
    const uri = new TextDecoder().decode(r.varbytes(1000));
    if (!/^https?:\/\/[A-Za-z0-9.\-:/_]+$/.test(uri)) throw new Error('ots: bad calendar address');
    return { kind: 'pending', uri };
  }
  if (equalBytes(a.tag, TAG_BITCOIN)) return { kind: 'bitcoin', height: r.varuint() };
  if (equalBytes(a.tag, TAG_LITECOIN)) return { kind: 'litecoin', height: r.varuint() };
  return { kind: 'unknown', tag: toHex(a.tag) };
}

export function pendingAttestation(uri: string): Attestation {
  const w = new Writer();
  w.varbytes(utf8(uri));
  return { tag: TAG_PENDING, payload: w.out() };
}

export function bitcoinAttestation(height: number): Attestation {
  const w = new Writer();
  w.varuint(height);
  return { tag: TAG_BITCOIN, payload: w.out() };
}

const sameAttestation = (a: Attestation, b: Attestation) => equalBytes(a.tag, b.tag) && equalBytes(a.payload, b.payload);
const compareAttestations = (a: Attestation, b: Attestation) => compareBytes(a.tag, b.tag) || compareBytes(a.payload, b.payload);

// ───────────── timestamps ─────────────

/** Reads a timestamp whose starting message is `msg` (a calendar's answer, or the body of an .ots file). */
export async function readTimestamp(r: Reader, msg: Uint8Array, depth = 0): Promise<TsNode> {
  if (depth > MAX_DEPTH) throw new Error('ots: too deep');
  const node: TsNode = { msg, attestations: [], ops: [] };
  const item = async (tag: number) => {
    if (tag === 0x00) {
      node.attestations.push(readAttestationRaw(r));
    } else {
      const op = readOp(r, tag);
      const child = await readTimestamp(r, await applyOp(op, msg), depth + 1);
      node.ops.push({ op, node: child });
    }
  };
  let tag = r.byte();
  while (tag === 0xff) {
    await item(r.byte());
    tag = r.byte();
  }
  await item(tag);
  return node;
}

/** A calendar's answer for `digest` (the whole body must be one timestamp). */
export async function parseTimestamp(bytes: Uint8Array, digest: Uint8Array): Promise<TsNode> {
  const r = new Reader(bytes);
  const node = await readTimestamp(r, digest);
  if (!r.done) throw new Error('ots: trailing bytes');
  return node;
}

export function writeTimestamp(w: Writer, node: TsNode): void {
  const atts = [...node.attestations].sort(compareAttestations);
  const ops = [...node.ops].sort((a, b) => compareOps(a.op, b.op));
  if (atts.length === 0 && ops.length === 0) throw new Error('ots: an empty timestamp cannot be written');
  const items: (() => void)[] = [
    ...atts.map((a) => () => {
      w.byte(0x00);
      writeAttestation(w, a);
    }),
    ...ops.map((o) => () => {
      writeOp(w, o.op);
      writeTimestamp(w, o.node);
    }),
  ];
  items.forEach((write, i) => {
    if (i < items.length - 1) w.byte(0xff);
    write();
  });
}

export function serializeTimestamp(node: TsNode): Uint8Array {
  const w = new Writer();
  writeTimestamp(w, node);
  return w.out();
}

/** Merges `b` into `a` (same message): attestations are joined, equal operations merged. */
export function mergeInto(a: TsNode, b: TsNode): void {
  if (!equalBytes(a.msg, b.msg)) throw new Error('ots: cannot merge timestamps of different messages');
  for (const att of b.attestations) if (!a.attestations.some((x) => sameAttestation(x, att))) a.attestations.push(att);
  for (const o of b.ops) {
    const same = a.ops.find((x) => sameOp(x.op, o.op));
    if (same) mergeInto(same.node, o.node);
    else a.ops.push(o);
  }
}

/** Every attestation in the tree with the message it attests (for Bitcoin: the block's merkle root). */
export function attestationsOf(node: TsNode): { msg: Uint8Array; att: ReadAttestation }[] {
  const out: { msg: Uint8Array; att: ReadAttestation }[] = [];
  const walk = (n: TsNode) => {
    for (const a of n.attestations) {
      try {
        out.push({ msg: n.msg, att: readAttestation(a) });
      } catch {
        out.push({ msg: n.msg, att: { kind: 'unknown', tag: toHex(a.tag) } });
      }
    }
    for (const o of n.ops) walk(o.node);
  };
  walk(node);
  return out;
}

/** The nodes that hold a calendar's pending attestation: where to ask that calendar for the Bitcoin upgrade. */
export function pendingCommitments(node: TsNode): { uri: string; commitment: Uint8Array; node: TsNode }[] {
  const out: { uri: string; commitment: Uint8Array; node: TsNode }[] = [];
  const walk = (n: TsNode) => {
    for (const a of n.attestations) {
      if (!equalBytes(a.tag, TAG_PENDING)) continue;
      const read = readAttestation(a);
      if (read.kind === 'pending') out.push({ uri: read.uri, commitment: n.msg, node: n });
    }
    for (const o of n.ops) walk(o.node);
  };
  walk(node);
  return out;
}

/** Puts a calendar's upgrade (a timestamp from `at.msg`) into the tree and drops the pending promise it replaces. */
export function applyUpgrade(at: TsNode, upgrade: TsNode, uri: string): void {
  mergeInto(at, upgrade);
  const confirmed = attestationsOf(upgrade).some((a) => a.att.kind === 'bitcoin');
  if (confirmed) {
    at.attestations = at.attestations.filter((a) => {
      if (!equalBytes(a.tag, TAG_PENDING)) return true;
      const read = readAttestation(a);
      return !(read.kind === 'pending' && read.uri === uri);
    });
  }
}

export function bitcoinHeights(node: TsNode): number[] {
  return attestationsOf(node)
    .map((a) => (a.att.kind === 'bitcoin' ? a.att.height : null))
    .filter((h): h is number => h !== null)
    .sort((x, y) => x - y);
}

/** A chain of operations from `msg`, ending in `tail` (whose message must be the chain's result). */
export async function chain(msg: Uint8Array, ops: Op[], tail: TsNode): Promise<TsNode> {
  const nodes: TsNode[] = [{ msg, attestations: [], ops: [] }];
  let cur = msg;
  for (const op of ops) {
    cur = await applyOp(op, cur);
    nodes.push({ msg: cur, attestations: [], ops: [] });
  }
  if (!equalBytes(cur, tail.msg)) throw new Error('ots: the operations do not lead to the timestamp');
  nodes[nodes.length - 1] = tail;
  for (let i = ops.length - 1; i >= 0; i--) nodes[i]!.ops.push({ op: ops[i]!, node: nodes[i + 1]! });
  return nodes[0]!;
}

/** A standard detached timestamp file (.ots) for a file whose SHA-256 is `fileSha256`. */
export function detachedFile(fileSha256: Uint8Array, node: TsNode): Uint8Array {
  if (!equalBytes(node.msg, fileSha256)) throw new Error('ots: the timestamp is not for this file');
  const w = new Writer();
  w.bytes(HEADER_MAGIC);
  w.varuint(1);
  w.byte(OP_SHA256);
  w.bytes(fileSha256);
  writeTimestamp(w, node);
  return w.out();
}

/** Reads a detached .ots file (SHA-256 files only). */
export async function readDetachedFile(bytes: Uint8Array): Promise<{ fileSha256: Uint8Array; node: TsNode }> {
  const r = new Reader(bytes);
  if (!equalBytes(r.bytes(HEADER_MAGIC.length), HEADER_MAGIC)) throw new Error('ots: not an OpenTimestamps proof');
  if (r.varuint() !== 1) throw new Error('ots: unknown version');
  if (r.byte() !== OP_SHA256) throw new Error('ots: only SHA-256 proofs are supported');
  const fileSha256 = r.bytes(32);
  const node = await readTimestamp(r, fileSha256);
  if (!r.done) throw new Error('ots: trailing bytes');
  return { fileSha256, node };
}

/** A copy of a tree (so merging into it leaves the original alone). */
export function cloneNode(n: TsNode): TsNode {
  return { msg: n.msg, attestations: n.attestations.map((a) => ({ tag: a.tag, payload: a.payload })), ops: n.ops.map((o) => ({ op: o.op, node: cloneNode(o.node) })) };
}
