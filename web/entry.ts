// The checker page (dist/checker.html): open it straight from the downloaded folder, in any browser. Drop in the signed
// PDF and its proof file, or the whole evidence pack. Everything is checked in the browser; nothing is uploaded. The only
// requests it makes are to two public Bitcoin block explorers, to confirm the block, when you are online.
import { checkFiles, type CheckReport, type CheckedStage, type SealCheck } from '../src/checker';

const $ = (sel: string): HTMLElement => document.querySelector(sel) as HTMLElement;
function el(tag: string, attrs: Record<string, string> = {}, ...kids: (Node | string | null | undefined)[]): HTMLElement {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v);
  for (const k of kids) if (k != null) n.append(k);
  return n;
}
const BADGE: Record<string, string> = { ok: 'Checks out', pending: 'Pending', fail: 'Does not match', missing: 'Not in the file' };

function row(label: string, state: string, text: string, links: { href: string; label: string }[] = [], badge?: string): HTMLElement {
  return el(
    'div',
    { class: `row ${state}` },
    el('div', { class: 'label' }, label),
    el('div', { class: 'badge' }, badge ?? BADGE[state] ?? state),
    el('div', { class: 'text' }, text, ...links.flatMap((l) => [' ', el('a', { href: l.href, target: '_blank', rel: 'noopener' }, l.label)])),
  );
}

function sealRow(seal: SealCheck): HTMLElement {
  const state = seal.state === 'ok' && seal.known !== false ? 'ok' : seal.state === 'none' ? 'missing' : 'fail';
  return row("The PDF's seal", state, seal.detail, [], seal.state === 'none' ? 'No seal' : seal.state === 'changed' ? 'Changed after sealing' : undefined);
}

function stageCard(r: CheckReport, s: CheckedStage): HTMLElement {
  const card = el('section', { class: 'card' }, el('h2', {}, s.stage === 'signed' ? 'The signed copy' : 'The original, as sent for signing'));
  const pdf = r.pdfs.find((p) => p.sha256 === s.fingerprint);
  const anyMatch = r.pdfs.some((p) => p.stage && p.from === 'given') || (!r.pdfs.some((p) => p.from === 'given') && r.pdfs.some((p) => p.stage));
  const which = s.stage === 'signed' ? 'the signed PDF' : 'the original PDF (as sent)';
  card.append(
    pdf
      ? row('Fingerprint (SHA-256)', 'ok', `${pdf.name}${pdf.from === 'pack' ? ' (inside the evidence pack)' : ''} has this fingerprint: ${s.fingerprint}`)
      : r.pdfs.length && !anyMatch
        ? row('Fingerprint (SHA-256)', 'fail', `None of the PDFs you dropped has the fingerprint in this proof (${s.fingerprint}). A changed file, even by one character, has a different fingerprint.`)
        : row('Fingerprint (SHA-256)', 'missing', `Drop ${which} too, to check it is this file (${s.fingerprint}).`, [], 'Not given'),
  );
  if (pdf && s.stage === 'signed') card.append(sealRow(pdf.seal));
  card.append(row('Path to the combined fingerprint', s.path, s.path === 'ok' ? `The fingerprint, mixed with its secret value, leads to the combined fingerprint ${s.root}.` : s.path === 'pending' ? 'Not combined yet: the fingerprint joins the next batch within a few minutes. Download the proof file again later.' : 'The path does not lead to the combined fingerprint: the proof file does not belong to this fingerprint, or it was edited.'));
  card.append(row('Bitcoin (OpenTimestamps)', s.bitcoin.status, s.bitcoin.detail, s.bitcoin.explorers.filter((e) => e.url).map((e) => ({ href: e.url!, label: `See it on ${e.name}` }))));
  for (const t of s.timestamps) card.append(row(`Time stamp: ${t.authority}`, t.status, t.detail));
  card.append(row('Sigstore public log', s.log.status, s.log.detail, s.log.url ? [{ href: s.log.url, label: 'See the entry' }] : []));
  return card;
}

async function run(list: File[]): Promise<void> {
  const out = $('#result');
  out.replaceChildren(el('p', { class: 'muted' }, 'Checking…'));
  const files = await Promise.all(list.map(async (f) => ({ name: f.name, bytes: new Uint8Array(await f.arrayBuffer()) })));
  const online = navigator.onLine;
  const r = await checkFiles(files, { online, commit: (window as unknown as { PACTOGRAPH_CHECKER_COMMIT?: string }).PACTOGRAPH_CHECKER_COMMIT ?? null });
  const nodes: Node[] = [el('div', { class: `summary ${r.summary.state === 'unaltered' ? 'ok' : r.summary.state === 'no_match' ? 'fail' : 'pending'}` }, el('strong', {}, r.summary.text))];
  if (r.title) nodes.push(el('p', { class: 'muted' }, `From the proof file: "${r.title}".`));
  for (const s of r.stages) nodes.push(stageCard(r, s));
  if (r.proof) for (const p of r.pdfs.filter((x) => !x.stage)) nodes.push(el('section', { class: 'card' }, el('h2', {}, `The PDF you dropped: ${p.name}`), row('Fingerprint (SHA-256)', 'fail', `${p.sha256}: not in this proof.`), sealRow(p.seal)));
  if (!r.proof) for (const p of r.pdfs) nodes.push(el('section', { class: 'card' }, el('h2', {}, p.name), row('Fingerprint (SHA-256)', 'missing', p.sha256, [], 'Worked out'), sealRow(p.seal)));
  if (r.access) {
    const state = r.access.state === 'intact' ? 'ok' : 'fail';
    nodes.push(el('section', { class: 'card' }, el('h2', {}, 'The access history'), row('Chain of fingerprints', state, r.access.detail, [], r.access.state === 'intact' ? 'Intact' : r.access.state === 'broken' ? 'Broken' : 'Unreadable')));
  }
  if (r.record) {
    const state = r.record.state === 'intact' ? 'ok' : 'fail';
    nodes.push(el('section', { class: 'card' }, el('h2', {}, 'The step-by-step record'), row('Chain of fingerprints', state, r.record.detail, [], r.record.state === 'intact' ? 'Intact' : r.record.state === 'broken' ? 'Broken' : 'Unreadable')));
  }
  nodes.push(el('p', { class: 'muted' }, online ? 'Checked in this browser. Nothing was uploaded; only two public Bitcoin explorers were asked about the block.' : 'Checked in this browser with no internet. The Bitcoin block can be confirmed with a public explorer once you are online.'));
  out.replaceChildren(...nodes);
}

function setup(): void {
  const drop = $('#drop');
  const input = $('#files') as HTMLInputElement;
  input.addEventListener('change', () => input.files && run(Array.from(input.files)));
  drop.addEventListener('dragover', (e) => {
    e.preventDefault();
    drop.classList.add('over');
  });
  drop.addEventListener('dragleave', () => drop.classList.remove('over'));
  drop.addEventListener('drop', (e) => {
    e.preventDefault();
    drop.classList.remove('over');
    if (e.dataTransfer?.files) run(Array.from(e.dataTransfer.files));
  });
}

setup();
