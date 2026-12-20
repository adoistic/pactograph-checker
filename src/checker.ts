// The checker in one call: give it the files someone has (the signed PDF, the original, the proof file or the evidence
// pack, record.json) and it reports each piece of evidence on its own, plus a plain summary. The page (web/) and the
// command-line tool (cli/) both use this, and so does Pactograph's own check page.
import { sha256, toHex } from './bytes';
import { PACTOGRAPH_SEAL_CERTS } from './certs';
import { checkProofInput, readProofInput, type CheckedStage, type ProofInput } from './check';
import { confirmWithExplorers, type Fetch } from './explorers';
import { checkRecord, type RecordCheck } from './record';
import { checkAccess, type AccessCheck } from './access';
import { certFingerprints, checkPdfSeal, type SealCheck } from './seal';
import { CHECKER_COMMIT, CHECKER_VERSION, checkerSourceUrl } from './version';
import { unzip } from './zip';

export type InputFile = { name: string; bytes: Uint8Array };

type FoundPdf = InputFile & { from: 'given' | 'pack' };

/** `from`: 'given' when the PDF was handed to the checker itself, 'pack' when it came out of an evidence pack. */
export type CheckedPdf = { name: string; sha256: string; stage: 'signed' | 'sent' | null; seal: SealCheck; from: 'given' | 'pack' };

export type CheckReport = {
  checker: { version: string; commit: string | null; source: string };
  /** False when no proof file was found among the files (the PDFs are still fingerprinted and their seals checked). */
  proof: boolean;
  error: string | null;
  title: string | null;
  pdfs: CheckedPdf[];
  stages: CheckedStage[];
  record: RecordCheck | null;
  /** The access history (access/access.json in an evidence pack). */
  access: AccessCheck | null;
  summary: { state: 'unaltered' | 'no_match' | 'incomplete'; text: string };
};

export type CheckOptions = {
  /** Ask public block explorers to confirm the Bitcoin block (default true). Nothing else ever goes online. */
  online?: boolean;
  fetch?: Fetch;
  /** Set by an app that vendors this checker: the commit it was built from. */
  commit?: string | null;
};

const isPdf = (b: Uint8Array) => b[0] === 0x25 && b[1] === 0x50 && b[2] === 0x44 && b[3] === 0x46;
const isZip = (b: Uint8Array) => b[0] === 0x50 && b[1] === 0x4b;
const readable = (iso: string) => new Date(iso).toUTCString().replace('GMT', 'UTC');

export async function checkFiles(files: InputFile[], opts: CheckOptions = {}): Promise<CheckReport> {
  const commit = opts.commit ?? CHECKER_COMMIT;
  const report: CheckReport = {
    checker: { version: CHECKER_VERSION, commit, source: checkerSourceUrl(commit) },
    proof: false,
    error: null,
    title: null,
    pdfs: [],
    stages: [],
    record: null,
    access: null,
    summary: { state: 'incomplete', text: '' },
  };
  const pdfs: FoundPdf[] = [];
  let proof: ProofInput | null = null;
  let record: unknown = null;
  let access: unknown = null;
  const loose = new Map<string, Uint8Array>();
  for (const f of files) {
    if (isPdf(f.bytes)) {
      pdfs.push({ ...f, from: 'given' });
    } else if (isZip(f.bytes)) {
      try {
        for (const z of unzip(f.bytes).files) {
          const base = z.name.split('/').pop()!;
          if (/\.pdf$/i.test(base) && base !== 'certificate.pdf' && isPdf(z.data)) pdfs.push({ name: base, bytes: z.data, from: 'pack' });
          if (/(^|\/)record\/record\.json$/.test(z.name)) record = JSON.parse(new TextDecoder().decode(z.data));
          if (/(^|\/)access\/access\.json$/.test(z.name)) access = JSON.parse(new TextDecoder().decode(z.data));
        }
      } catch {
        /* read as a proof file below */
      }
      const p = readProofInput(f.bytes);
      if (!('error' in p)) proof = p;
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
    } else if (/\.json$/i.test(f.name) && f.bytes[0] === 0x7b && !/sigstore-entry\.json$/i.test(f.name)) {
      const p = readProofInput(f.bytes);
      if (!('error' in p)) proof = { proofJson: p.proofJson, files: new Map([...((proof as ProofInput | null)?.files ?? []), ...p.files]) };
      else report.error = `${f.name}: ${p.error}`;
    } else {
      loose.set(f.name, f.bytes); // an .ots, .tsr or sigstore-entry.json dropped beside proof.json
    }
  }
  if (proof && loose.size) for (const [n, d] of loose) if (!proof.files.has(n)) proof.files.set(n, d);
  const known = await certFingerprints(PACTOGRAPH_SEAL_CERTS);
  const online = opts.online !== false;
  if (proof) {
    const result = await checkProofInput(proof, {
      pdfSha256: null,
      confirmBlock: (height, merkleRoot) => (online ? confirmWithExplorers(height, merkleRoot, opts.fetch) : Promise.resolve([])),
      held: async () => null,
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
      // the same file given directly and inside a pack counts as given
      if (f.from === 'given') Object.assign(seen, { from: 'given', name: f.name });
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

/**
 * The headline is about the PDFs the person gave. The PDFs inside an evidence pack are judged only when no PDF was given
 * (the pack on its own); a changed copy checked beside a genuine pack does not match, whatever the pack holds.
 */
function summarise(r: CheckReport): CheckReport['summary'] {
  if (!r.proof) return { state: 'incomplete', text: r.error ?? 'Add the proof file (proof.json, the proof .zip or the evidence pack) to check the PDF against the outside records.' };
  if (r.pdfs.length === 0) return { state: 'incomplete', text: 'Add the PDF too, to check that it is the file in this proof.' };
  const given = r.pdfs.filter((p) => p.from === 'given');
  const judged = given.length ? given : r.pdfs;
  const stranger = judged.find((p) => !p.stage);
  if (stranger) {
    const which = judged.length === 1 ? 'The PDF' : stranger.name;
    return { state: 'no_match', text: `Does not match. ${which} is not the file in this proof: it has been changed, or it is a different file.` };
  }
  const main = r.stages.find((s) => s.stage === 'signed' && judged.some((p) => p.sha256 === s.fingerprint)) ?? r.stages.find((s) => judged.some((p) => p.sha256 === s.fingerprint))!;
  if (main.path === 'pending') {
    return { state: 'incomplete', text: 'The PDF is the file in this proof, but its fingerprint has not been combined into a batch yet (this happens every few minutes). Download the proof file or the evidence pack again later to check it against the outside records.' };
  }
  if (main.path !== 'ok') return { state: 'no_match', text: 'Does not match. The proof file does not lead from this PDF to the records it names.' };
  const times = [
    ...(main.bitcoin.status === 'ok' && main.bitcoin.blockTime ? [main.bitcoin.blockTime] : []),
    ...main.timestamps.filter((t) => t.status === 'ok' && t.time).map((t) => t.time!),
    ...(main.log.status === 'ok' && main.log.integratedTime ? [main.log.integratedTime] : []),
  ].sort();
  if (times.length === 0) return { state: 'incomplete', text: 'The PDF matches the proof file, but none of its outside records could be confirmed yet.' };
  const which = main.stage === 'signed' ? 'This signed PDF' : 'This PDF (the original, as sent for signing)';
  return { state: 'unaltered', text: `${which} is unaltered since it was recorded on ${readable(times[0]!)}.` };
}

export type { CheckedStage, SealCheck, RecordCheck, AccessCheck };
