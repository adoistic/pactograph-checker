// pactograph-check: the checker on the command line (Node 20 or later).
//   node dist/pactograph-check.mjs <signed.pdf> <proof.zip | proof.json | evidence-pack.zip> [more files] [--json] [--offline]
// Exit code: 0 unaltered, 1 does not match, 2 incomplete or unreadable.
import { readFileSync } from 'node:fs';
import { basename } from 'node:path';
import { checkFiles } from '../src/checker';

const args = process.argv.slice(2);
const json = args.includes('--json');
const offline = args.includes('--offline');
const paths = args.filter((a) => !a.startsWith('--'));
if (paths.length === 0 || args.includes('--help')) {
  console.log('Usage: pactograph-check <signed.pdf> <proof.zip | proof.json | evidence-pack.zip> [more files] [--json] [--offline]');
  console.log('Checks a Pactograph agreement against its outside records (Bitcoin, time-stamp authorities, the Sigstore log).');
  console.log('Nothing is uploaded; online, it asks two public Bitcoin explorers to confirm the block.');
  process.exit(paths.length === 0 ? 2 : 0);
}

const files = paths.map((p) => ({ name: basename(p), bytes: new Uint8Array(readFileSync(p)) }));
const r = await checkFiles(files, { online: !offline });
if (json) {
  console.log(JSON.stringify(r, null, 2));
} else {
  const mark = (s: string) => ({ ok: '✓', pending: '…', fail: '✗', missing: '-' })[s] ?? s;
  console.log(r.summary.text);
  if (r.title) console.log(`"${r.title}"`);
  for (const p of r.pdfs) console.log(`\n${p.name}${p.from === 'pack' ? ' (inside the evidence pack)' : ''}\n  fingerprint ${p.sha256}${p.stage ? ` (the ${p.stage} copy in the proof)` : ' (NOT in this proof)'}\n  ${mark(p.seal.state === 'ok' && p.seal.known !== false ? 'ok' : p.seal.state === 'none' ? 'missing' : 'fail')} seal: ${p.seal.detail}`);
  for (const s of r.stages) {
    console.log(`\n${s.stage === 'signed' ? 'The signed copy' : 'The original, as sent'}: ${s.fingerprint}`);
    console.log(`  ${mark(s.path)} path to the combined fingerprint ${s.root ?? ''}`);
    console.log(`  ${mark(s.bitcoin.status)} Bitcoin: ${s.bitcoin.detail}`);
    for (const e of s.bitcoin.explorers) if (e.url) console.log(`      ${e.ok ? 'confirmed' : 'NOT confirmed'} by ${e.name}: ${e.url}`);
    for (const t of s.timestamps) console.log(`  ${mark(t.status)} time stamp (${t.authority}): ${t.detail}`);
    console.log(`  ${mark(s.log.status)} Sigstore: ${s.log.detail}${s.log.url ? ` ${s.log.url}` : ''}`);
  }
  if (r.record) console.log(`\nThe record: ${r.record.detail}`);
  if (r.access) console.log(`The access history: ${r.access.detail}`);
  console.log(`\nChecker ${r.checker.version} (${r.checker.source})`);
}
process.exit(r.summary.state === 'unaltered' ? 0 : r.summary.state === 'no_match' ? 1 : 2);
