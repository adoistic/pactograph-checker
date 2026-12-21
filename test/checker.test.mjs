// Tests against the built library (npm run build first) and the real samples in samples/. Offline: the Bitcoin block
// is not looked up here (the samples' Bitcoin proofs may still be pending anyway).
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { accessHashInput, checkAccess, checkFiles, checkRecord, fromHex, PACTOGRAPH_LOG_KEYS, PACTOGRAPH_SEAL_CERTS, ripemd160, sha256, toHex, unzip, zip } from '../dist/pactograph-checker.mjs';

const read = (p) => ({ name: p.split('/').pop(), bytes: new Uint8Array(readFileSync(new URL(`../${p}`, import.meta.url))) });
const signed = read('samples/sample-signed.pdf');
const altered = read('samples/sample-altered.pdf');
const proof = read('samples/sample-proof.zip');
const pack = read('samples/sample-evidence-pack.zip');
const offline = { online: false };

test('the signed sample with its proof file: unaltered, every outside record and the seal check out', async () => {
  const r = await checkFiles([signed, proof], offline);
  assert.equal(r.summary.state, 'unaltered');
  assert.match(r.summary.text, /^This signed PDF is unaltered since it was recorded on /);
  const s = r.stages.find((x) => x.stage === 'signed');
  assert.equal(s.path, 'ok');
  assert.deepEqual(s.timestamps.map((t) => [t.status, t.signature]), [['ok', 'ok'], ['ok', 'ok']]);
  assert.equal(s.log.status, 'ok');
  assert.match(s.log.detail, /Pactograph's published log key/);
  assert.ok(['ok', 'pending'].includes(s.bitcoin.status));
  assert.equal(r.pdfs[0].stage, 'signed');
  assert.equal(r.pdfs[0].seal.state, 'ok');
  assert.equal(r.pdfs[0].seal.known, true);
});

test('a copy changed by one character does not match, and its seal says so', async () => {
  const r = await checkFiles([altered, proof], offline);
  assert.equal(r.summary.state, 'no_match');
  assert.match(r.summary.text, /^Does not match/);
  assert.equal(r.pdfs[0].stage, null);
  assert.equal(r.pdfs[0].seal.state, 'broken');
});

test('a changed copy checked beside the genuine evidence pack does not match: the headline is about the file given', async () => {
  const r = await checkFiles([altered, pack], offline);
  assert.equal(r.summary.state, 'no_match');
  assert.match(r.summary.text, /^Does not match/);
  const given = r.pdfs.find((p) => p.from === 'given');
  assert.equal(given.stage, null);
  assert.equal(given.name, 'sample-altered.pdf');
  // the pack's own PDFs are still listed, marked as coming from the pack
  assert.ok(r.pdfs.filter((p) => p.from === 'pack').every((p) => p.stage));
  // and in either order
  assert.equal((await checkFiles([pack, altered], offline)).summary.state, 'no_match');
});

test('the genuine copy beside its evidence pack is unaltered, and counts as given', async () => {
  for (const files of [[signed, pack], [pack, signed]]) {
    const r = await checkFiles(files, offline);
    assert.equal(r.summary.state, 'unaltered');
    assert.equal(r.pdfs.find((p) => p.stage === 'signed').from, 'given');
  }
});

test('a proof file made before the signed copy was batched is still being recorded, not a mismatch', async () => {
  const files = unzip(proof.bytes).files;
  const pj = JSON.parse(new TextDecoder().decode(files.find((f) => f.name === 'proof.json').data));
  const s = pj.stages.find((x) => x.stage === 'signed');
  // what Pactograph writes for a fingerprint still waiting for its batch
  Object.assign(s, { path: null, root: null, batchedAt: null, note: 'Waiting for the next batch (every few minutes). Download the proof file again later.' });
  delete s.bitcoin;
  delete s.timestamps;
  delete s.log;
  const early = zip(files.filter((f) => !f.name.startsWith('signed/')).map((f) => (f.name === 'proof.json' ? { name: f.name, data: new TextEncoder().encode(JSON.stringify(pj)) } : f)));
  const r = await checkFiles([signed, { name: 'early-proof.zip', bytes: early }], offline);
  assert.equal(r.stages.find((x) => x.stage === 'signed').path, 'pending');
  assert.equal(r.summary.state, 'incomplete');
  assert.match(r.summary.text, /has not been combined into a batch yet/);
  // a changed copy against the same early proof still does not match
  assert.equal((await checkFiles([altered, { name: 'early-proof.zip', bytes: early }], offline)).summary.state, 'no_match');
});

test('proof.json on its own names the time-stamp, Bitcoin and Sigstore files it does not hold: "not given", never "not yet"', async () => {
  const pj = unzip(proof.bytes).files.find((f) => f.name === 'proof.json');
  const r = await checkFiles([signed, { name: 'proof.json', bytes: pj.data }], offline);
  const s = r.stages.find((x) => x.stage === 'signed');
  assert.ok(s.timestamps.length > 0);
  for (const t of s.timestamps) {
    assert.equal(t.status, 'missing');
    assert.match(t.detail, /^Time-stamp file not given: drop the proof \.zip or the whole evidence pack/);
  }
  assert.match(s.log.detail, /^Sigstore entry not given/);
  // with the proof .zip they all check out
  const full = (await checkFiles([signed, proof], offline)).stages.find((x) => x.stage === 'signed');
  assert.ok(full.timestamps.every((t) => t.status === 'ok'));
});

test('the evidence pack on its own: the PDFs, the proof and the record, all intact', async () => {
  const r = await checkFiles([pack], offline);
  assert.equal(r.summary.state, 'unaltered');
  assert.equal(r.record.state, 'intact');
  assert.ok(r.record.steps > 5);
  assert.deepEqual(r.pdfs.map((p) => p.stage).sort(), ['sent', 'signed']);
});

test('a record with one step changed is broken at that step', async () => {
  const files = unzip(pack.bytes).files;
  const rec = JSON.parse(new TextDecoder().decode(files.find((f) => f.name === 'record/record.json').data));
  assert.equal((await checkRecord(rec)).state, 'intact');
  rec.steps[2].device = 'Someone else';
  const broken = await checkRecord(rec);
  assert.equal(broken.state, 'broken');
  assert.equal(broken.brokenAt, 3);
  const removed = JSON.parse(new TextDecoder().decode(files.find((f) => f.name === 'record/record.json').data));
  removed.steps.splice(4, 1);
  assert.equal((await checkRecord(removed)).state, 'broken');
});

test('a proof file edited to claim another fingerprint no longer reaches the combined fingerprint', async () => {
  const files = unzip(proof.bytes).files;
  const pj = JSON.parse(new TextDecoder().decode(files.find((f) => f.name === 'proof.json').data));
  pj.stages[0].fingerprint = toHex(fromHex(pj.stages[0].fingerprint).map((b, i) => (i === 0 ? b ^ 1 : b)));
  const edited = zip(files.map((f) => (f.name === 'proof.json' ? { name: f.name, data: new TextEncoder().encode(JSON.stringify(pj)) } : f)));
  const r = await checkFiles([{ name: 'proof.zip', bytes: edited }], offline);
  assert.equal(r.stages[0].path, 'fail');
});

test('without a proof file the PDF is still fingerprinted and its seal checked, and nothing is claimed', async () => {
  const r = await checkFiles([signed], offline);
  assert.equal(r.proof, false);
  assert.equal(r.summary.state, 'incomplete');
  assert.equal(r.pdfs[0].seal.state, 'ok');
});

test('the built-in keys are the published files in certs/ (pactograph.com and the preview)', () => {
  const pem = (f) => readFileSync(new URL(`../certs/${f}`, import.meta.url), 'utf8').trim();
  assert.deepEqual(PACTOGRAPH_SEAL_CERTS, [pem('pactograph-seal-preview.pem'), pem('pactograph-seal-production.pem')]);
  assert.deepEqual(PACTOGRAPH_LOG_KEYS, [pem('pactograph-log-key-preview.pem'), pem('pactograph-log-key-production.pem')]);
  assert.match(PACTOGRAPH_SEAL_CERTS[1], /^-----BEGIN CERTIFICATE-----/);
  assert.match(PACTOGRAPH_LOG_KEYS[1], /^-----BEGIN PUBLIC KEY-----/);
});

test('RIPEMD-160 (older OpenTimestamps calendars use it) gives the reference values', () => {
  const t = (s) => toHex(ripemd160(new TextEncoder().encode(s)));
  assert.equal(t(''), '9c1185a5c5e9fc54612808977ee8f548b2258d31');
  assert.equal(t('abc'), '8eb208f7e05d987a9b044a8e98c6b087f15a0bfc');
  assert.equal(t('message digest'), '5d0689ef49d2fae572b881b123a85ffa21595f36');
});

test('an access history is checked like the record: intact, and broken by one changed entry', async () => {
  const entries = [];
  let prev = null;
  for (let seq = 1; seq <= 3; seq++) {
    const e = { agreement_id: 'ag_example', workspace_id: 'w_example', seq, at: 1797667000000 + seq, action: 'download', file: 'signed', via: seq === 2 ? 'email_link' : 'app', who_kind: seq === 2 ? 'signer' : 'member', who_id: `id${seq}`, who_name: `Person ${seq}`, who_email: `person${seq}@example.com`, key_id: null, key_name: null, reason: null, reference: null, held_until: null, ip: '192.0.2.1', user_agent: 'Example', device: 'Mac · Safari', country: 'IN', city: null, prev_hash: prev, hash: '' };
    e.hash = toHex(await sha256(new TextEncoder().encode(accessHashInput(e))));
    entries.push(e);
    prev = e.hash;
  }
  const json = { format: 'pactograph-access/1', entries };
  assert.equal((await checkAccess(json)).state, 'intact');
  const changed = structuredClone(json);
  changed.entries[1].who_name = 'Someone else';
  const r = await checkAccess(changed);
  assert.equal(r.state, 'broken');
  assert.equal(r.brokenAt, 2);
  const empty = await checkAccess({ format: 'pactograph-access/1', entries: [] });
  assert.equal(empty.state, 'intact');
});

test('a real access history (rows written by Pactograph\'s recordAccess) checks out, and fails when one entry is changed', async () => {
  const real = JSON.parse(readFileSync(new URL('./fixtures/access-real.json', import.meta.url), 'utf8'));
  const ok = await checkAccess(real);
  assert.equal(ok.state, 'intact');
  assert.equal(ok.entries, real.entries.length);
  assert.equal(ok.head, real.entries[real.entries.length - 1].hash);
  const changed = structuredClone(real);
  changed.entries[1].via = 'app';
  const broken = await checkAccess(changed);
  assert.equal(broken.state, 'broken');
  assert.equal(broken.brokenAt, 2);
});
