// Checking a proof file: the path from the fingerprint to the combined fingerprint, the Bitcoin proof (OpenTimestamps),
// each RFC 3161 time stamp and its signature, and the Sigstore log entry. Each piece is checked on its own and reported
// with its own result. Results say only whether each record matches ("unaltered since it was recorded on …", "does not match").
// No database, no server: Pactograph's app runs this same code, and so do the page and the command-line tool here.
import { HEX64, fromHex, sha256, toHex } from './bytes';
import { isPath, pathReachesRoot, type PathStep } from './merkle';
import { attestationsOf, readDetachedFile, type TsNode } from './ots';
import { acceptRekorEntry, rekorSearchUrl, rekorSignatureOk, samePublicKey } from './rekor';
import { PACTOGRAPH_LOG_KEYS } from './certs';
import { readTimeStampResponse } from './tsa';
import { unzip } from './zip';
import { verifyTimeStampSignature } from './cms';

export const PROOF_FORMAT = 'pactograph-proof/1';

export type CheckState = 'ok' | 'pending' | 'fail' | 'missing';

/** How the block at a height is confirmed: each explorer's answer (or no answer). */
export type ExplorerAnswer = { name: string; ok: boolean; answered: boolean; url: string | null; time: number | null };
export type ConfirmBlock = (height: number, merkleRoot: string) => Promise<ExplorerAnswer[]>;
/** What Pactograph still holds about a fingerprint (the Worker asks its proof directory; offline: unknown). */
export type HeldLookup = (fingerprint: string, salt: string) => Promise<{ held: 'held' | 'deleted' | 'not_held'; deletedAt: number | null } | null>;

export type CheckedStage = {
  stage: 'sent' | 'signed';
  fingerprint: string;
  root: string | null;
  batchedAt: string | null;
  /** The fingerprint, mixed with its secret value, leads to the combined fingerprint. */
  path: CheckState;
  bitcoin: { status: CheckState; blockHeight: number | null; blockTime: string | null; calendars: string[]; explorers: { name: string; ok: boolean; url: string | null }[]; detail: string };
  timestamps: { authority: string; status: CheckState; time: string | null; signature: CheckState; signer: string | null; detail: string }[];
  log: { status: CheckState; logIndex: number | null; integratedTime: string | null; url: string | null; detail: string };
  /** What Pactograph's own proof directory says about this fingerprint ('unknown' offline). */
  held: 'held' | 'deleted' | 'not_held' | 'unknown';
  deletedAt: number | null;
};

export type CheckFileResult =
  | { ok: false; error: string }
  | {
      ok: true;
      format: string;
      title: string | null;
      /** When the PDF's fingerprint was given: which stage it is (or none: the PDF does not match this proof). */
      pdf: 'signed' | 'sent' | 'none' | null;
      stages: CheckedStage[];
    };

type ProofJsonStage = {
  stage?: string;
  file?: string;
  fingerprint?: string;
  salt?: string;
  leaf?: string;
  path?: unknown;
  root?: string | null;
  batchedAt?: string | null;
  timestamps?: { authority?: string; file?: string | null }[];
  log?: { file?: string | null } | null;
  bitcoin?: { file?: string | null } | null;
};

const dec = new TextDecoder();
/** A time as people read it: "Sat, 19 Dec 2026 08:07:26 UTC". */
const readable = (ms: number) => new Date(ms).toUTCString().replace('GMT', 'UTC');

export type ProofInput = { proofJson: ProofJson; files: Map<string, Uint8Array> };
type ProofJson = { format?: string; agreement?: { title?: string }; stages?: ProofJsonStage[] };

/** Reads a proof.json, a proof .zip or an evidence pack .zip (proof.json anywhere inside). */
export function readProofInput(bytes: Uint8Array): ProofInput | { error: string } {
  let files = new Map<string, Uint8Array>();
  let proofJson: ProofJson;
  try {
    if (bytes[0] === 0x50 && bytes[1] === 0x4b) {
      const z = unzip(bytes);
      files = new Map(z.files.map((f) => [f.name, f.data]));
      const pj = [...files.entries()].filter(([n]) => n === 'proof.json' || n.endsWith('/proof.json')).sort((x, y) => x[0].length - y[0].length)[0];
      if (!pj) return { error: 'This zip has no proof.json, so it is not a Pactograph proof file.' };
      const prefix = pj[0].slice(0, pj[0].length - 'proof.json'.length);
      if (prefix) files = new Map([...files.entries()].filter(([n]) => n.startsWith(prefix)).map(([n, d]) => [n.slice(prefix.length), d]));
      proofJson = JSON.parse(dec.decode(pj[1]));
    } else {
      proofJson = JSON.parse(dec.decode(bytes));
    }
  } catch {
    return { error: 'This is not a Pactograph proof file (proof.json or the proof .zip).' };
  }
  return { proofJson, files };
}

export async function checkProofInput(input: ProofInput, opts: { pdfSha256: string | null; confirmBlock: ConfirmBlock; held: HeldLookup }): Promise<CheckFileResult> {
  const { proofJson, files } = input;
  if (proofJson?.format !== PROOF_FORMAT || !Array.isArray(proofJson.stages) || proofJson.stages.length === 0 || proofJson.stages.length > 4) {
    return { ok: false, error: 'This is not a Pactograph proof file (proof.json or the proof .zip).' };
  }
  const stages: CheckedStage[] = [];
  for (const s of proofJson.stages) {
    if ((s.stage !== 'sent' && s.stage !== 'signed') || !s.fingerprint || !HEX64.test(s.fingerprint) || !s.salt || !HEX64.test(s.salt)) {
      return { ok: false, error: 'This proof file is damaged: a fingerprint or its secret value is missing.' };
    }
    stages.push(await checkStage(s as ProofJsonStage & { stage: 'sent' | 'signed'; fingerprint: string; salt: string }, files, opts));
  }
  let pdf: 'signed' | 'sent' | 'none' | null = null;
  if (opts.pdfSha256) pdf = stages.find((s) => s.fingerprint === opts.pdfSha256)?.stage ?? 'none';
  return { ok: true, format: proofJson.format, title: typeof proofJson.agreement?.title === 'string' ? proofJson.agreement.title.slice(0, 200) : null, pdf, stages };
}

async function checkStage(s: ProofJsonStage & { stage: 'sent' | 'signed'; fingerprint: string; salt: string }, files: Map<string, Uint8Array>, opts: { confirmBlock: ConfirmBlock; held: HeldLookup }): Promise<CheckedStage> {
  const fp = fromHex(s.fingerprint);
  const leaf = await sha256(new Uint8Array([...fp, ...fromHex(s.salt)]));
  const root = s.root && HEX64.test(s.root) ? fromHex(s.root) : null;
  const path: PathStep[] | null = isPath(s.path) ? s.path : null;
  const pathOk = !!root && !!path && (await pathReachesRoot(leaf, path, root));
  const out: CheckedStage = {
    stage: s.stage,
    fingerprint: s.fingerprint,
    root: s.root ?? null,
    batchedAt: typeof s.batchedAt === 'string' ? s.batchedAt : null,
    path: !root ? 'pending' : pathOk ? 'ok' : 'fail',
    bitcoin: { status: 'missing', blockHeight: null, blockTime: null, calendars: [], explorers: [], detail: 'No OpenTimestamps file for this copy.' },
    timestamps: [],
    log: { status: 'missing', logIndex: null, integratedTime: null, url: null, detail: 'No Sigstore entry for this copy.' },
    held: 'unknown',
    deletedAt: null,
  };

  // Bitcoin (OpenTimestamps): the .ots must be for this fingerprint and pass through the combined fingerprint
  const otsName = s.bitcoin?.file ?? [...files.keys()].find((n) => n.endsWith('.ots') && (s.file ? n === `${s.file}.ots` : true));
  const ots = otsName ? files.get(otsName) : undefined;
  if (!ots && s.bitcoin?.file) out.bitcoin = { ...out.bitcoin, detail: `OpenTimestamps file not given: drop the proof .zip or the whole evidence pack, which hold ${s.bitcoin.file}.` };
  if (ots) {
    try {
      const { fileSha256, node } = await readDetachedFile(ots);
      if (toHex(fileSha256) !== s.fingerprint) {
        out.bitcoin = { ...out.bitcoin, status: 'fail', detail: 'The OpenTimestamps file is for a different file.' };
      } else if (root && !passesThrough(node, root)) {
        out.bitcoin = { ...out.bitcoin, status: 'fail', detail: 'The OpenTimestamps file does not lead through the combined fingerprint.' };
      } else {
        const atts = attestationsOf(node);
        const calendars = [...new Set(atts.flatMap((a) => (a.att.kind === 'pending' ? [new URL(a.att.uri).host] : [])))];
        const onBitcoin = atts.flatMap((a) => (a.att.kind === 'bitcoin' ? [{ height: a.att.height, merkleRoot: toHex(a.msg.slice().reverse()) }] : [])).sort((a, b) => a.height - b.height);
        if (onBitcoin.length === 0) {
          out.bitcoin = { ...out.bitcoin, status: 'pending', calendars, detail: 'Being recorded on Bitcoin (this takes a few hours). The calendars have promised to record it.' };
        } else {
          // confirmed against two independent public explorers: the block at that height must hold this proof
          const best = onBitcoin[0]!;
          const explorers = await opts.confirmBlock(best.height, best.merkleRoot).catch(() => [] as ExplorerAnswer[]);
          const contradicted = explorers.some((e) => e.answered && !e.ok);
          const confirmed = explorers.filter((e) => e.ok);
          const time = confirmed.find((e) => e.time)?.time ?? null;
          out.bitcoin = {
            status: contradicted ? 'fail' : confirmed.length > 0 ? 'ok' : 'pending',
            blockHeight: best.height,
            blockTime: time ? new Date(time).toISOString() : null,
            calendars,
            explorers: explorers.map((e) => ({ name: e.name, ok: e.ok, url: e.url })),
            detail: contradicted
              ? `Bitcoin block ${best.height} does not hold this proof.`
              : confirmed.length > 0
                ? `Recorded on Bitcoin in block ${best.height}${time ? ` on ${readable(time)}` : ''}, confirmed with ${confirmed.map((e) => e.name).join(' and ')}.`
                : `Recorded on Bitcoin in block ${best.height}; the public explorers could not be reached just now to confirm it.`,
          };
        }
      }
    } catch (err) {
      out.bitcoin = { ...out.bitcoin, status: 'fail', detail: `The OpenTimestamps file cannot be read (${(err as Error).message}).` };
    }
  }

  // RFC 3161 time stamps: each must cover the combined fingerprint, and its signature must check out
  for (const t of s.timestamps ?? []) {
    const authority = typeof t.authority === 'string' ? t.authority.slice(0, 80) : 'Time-stamp authority';
    const der = t.file ? files.get(t.file) : undefined;
    if (!der) {
      // named in proof.json but not dropped with it (proof.json on its own holds no time-stamp files), or not made yet
      const detail = t.file ? 'Time-stamp file not given: drop the proof .zip or the whole evidence pack, which hold it.' : 'Not in this proof file yet.';
      out.timestamps.push({ authority, status: 'missing', time: null, signature: 'missing', signer: null, detail });
      continue;
    }
    try {
      const info = readTimeStampResponse(der);
      if (!root || info.hashedMessage !== toHex(root)) {
        out.timestamps.push({ authority, status: 'fail', time: null, signature: 'missing', signer: null, detail: 'This time stamp is for something else.' });
        continue;
      }
      const sig = await verifyTimeStampSignature(der).catch((err: Error) => ({ ok: false as const, signer: null, detail: err.message }));
      out.timestamps.push({
        authority,
        status: sig.ok ? 'ok' : 'fail',
        time: new Date(info.genTime).toISOString(),
        signature: sig.ok ? 'ok' : 'fail',
        signer: sig.signer,
        detail: sig.ok ? `Signed by ${sig.signer ?? authority} for the combined fingerprint at ${readable(info.genTime)}.` : `The time stamp's signature does not check out (${sig.detail}).`,
      });
    } catch (err) {
      out.timestamps.push({ authority, status: 'fail', time: null, signature: 'fail', signer: null, detail: `This time stamp cannot be read (${(err as Error).message}).` });
    }
  }

  // Sigstore (Rekor): the entry must record SHA-256 of the combined fingerprint
  const logName = s.log?.file ?? undefined;
  const logBytes = logName ? files.get(logName) : undefined;
  if (!logBytes && logName) out.log = { ...out.log, detail: 'Sigstore entry not given: drop the proof .zip or the whole evidence pack, which hold it.' };
  if (logBytes && root) {
    try {
      const entry = await acceptRekorEntry(JSON.parse(dec.decode(logBytes)), root);
      const signed = await rekorSignatureOk(entry, root);
      const ours = !!entry.publicKeyPem && PACTOGRAPH_LOG_KEYS.some((k) => samePublicKey(k, entry.publicKeyPem!));
      out.log = signed
        ? { status: 'ok', logIndex: entry.logIndex, integratedTime: new Date(entry.integratedTime * 1000).toISOString(), url: rekorSearchUrl(entry.logIndex), detail: `Entry ${entry.logIndex} in the Sigstore public log records the combined fingerprint, added ${readable(entry.integratedTime * 1000)}${ours ? ", signed with Pactograph's published log key" : ''}.` }
        : { status: 'fail', logIndex: entry.logIndex, integratedTime: null, url: rekorSearchUrl(entry.logIndex), detail: "The log entry's signature does not check out." };
    } catch (err) {
      out.log = { status: 'fail', logIndex: null, integratedTime: null, url: null, detail: `The log entry does not match (${(err as Error).message}).` };
    }
  }

  // What Pactograph itself still holds (the proof directory keeps fingerprints after an agreement is deleted)
  const held = await opts.held(s.fingerprint, s.salt).catch(() => null);
  if (held) {
    out.held = held.held;
    out.deletedAt = held.deletedAt;
  }
  return out;
}

/** Whether any message in the timestamp tree equals `root` (the .ots goes through the batch's combined fingerprint). */
function passesThrough(node: TsNode, root: Uint8Array): boolean {
  const stack = [node];
  while (stack.length) {
    const n = stack.pop()!;
    if (n.msg.length === root.length && toHex(n.msg) === toHex(root)) return true;
    for (const o of n.ops) stack.push(o.node);
  }
  return false;
}

