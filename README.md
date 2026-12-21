# Pactograph checker

Check a [Pactograph](https://pactograph.com) agreement against its outside records, **without trusting Pactograph or
Thothica**. Pactograph agreements are tamper-evident and independently verifiable: any change to a signed agreement shows
up when it is checked. This is the code that does the checking. It is open source (Apache 2.0) so anyone can read it,
run it, or write their own.

Pactograph's own check page (pactograph.com/check) and the offline checker in every evidence pack are built from this
code, and each shows the version and the commit it was built from.

## What it checks

Give it the signed PDF and its proof file (or the whole evidence pack). Each piece of evidence gets its own result:

- **The fingerprint.** The SHA-256 of the PDF. A copy that differs by even one character has a different fingerprint.
- **The path to the combined fingerprint.** Pactograph mixes each fingerprint with a secret random value and combines
  the fingerprints of many documents into one (a Merkle tree). Only that combined fingerprint is ever made public, so the
  public records reveal nothing about any agreement. The proof file holds the path from this PDF to the combined
  fingerprint.
- **Bitcoin (OpenTimestamps).** The combined fingerprint is written into the Bitcoin public record. The checker follows the
  standard `.ots` proof to the Bitcoin block and, when you are online, confirms the block with two independent public
  explorers (blockstream.info and mempool.space). Recording on Bitcoin takes a few hours; until then it says pending.
- **The time stamps (RFC 3161).** FreeTSA and DigiCert each signed the combined fingerprint with the time. The checker
  checks each signature up to the authority's root certificate (built in, from the authorities' own sites; see `certs/`).
- **The Sigstore public log.** Pactograph adds an entry for the combined fingerprint to the Sigstore (Rekor) log, run by
  the Linux Foundation, where entries can only be added. The checker checks the entry records exactly this combined
  fingerprint and that its signature checks out, and says when it was signed with Pactograph's published log key
  (`certs/pactograph-log-key-production.pem` for pactograph.com, `certs/pactograph-log-key-preview.pem` for the preview).
- **The PDF's seal.** The signed PDF carries Pactograph's own digital seal. The checker checks it covers the whole file and
  that the certificate is one of Pactograph's published seal certificates: `certs/pactograph-seal-production.pem`
  ("Pactograph document seal", pactograph.com) or `certs/pactograph-seal-preview.pem` (the preview).
- **The step-by-step record** (in the evidence pack). Each step carries the fingerprint of the one before it, so a
  changed, removed or reordered step shows up.
- **The access history** (in the evidence pack): every open and download of the agreement's files, its own chain of
  fingerprints, checked the same way.

Results say only what the records show: "unaltered since it was recorded on …", "does not match", or, for a proof
file made in the first minutes after signing, that the fingerprint has not been combined into a batch yet. Given a PDF
and an evidence pack, the result is about the PDF you give, not the copy inside the pack.

**What the proof shows:** this exact file existed at the times shown and has not changed since. **What it does not
show:** who a person really is, or that they agreed freely. Pactograph is a signing tool, never a party to an agreement.

## Use it

### In a browser, offline

Download this repository (or just [`dist/checker.html`](dist/checker.html)) and open `dist/checker.html` straight from
the folder. Drop in the PDF and the proof .zip, or the evidence pack (proof.json on its own does not hold the time-stamp
files). Everything is checked in your browser and nothing is
uploaded. The only requests it ever makes are to two public Bitcoin explorers, to confirm the block, when you are online.
It never contacts Pactograph.

### On the command line

Needs Node.js 20 or later. No install step: the tool is one file.

```bash
node dist/pactograph-check.mjs "Agreement (signed).pdf" "Agreement (signed) - proof.zip"
node dist/pactograph-check.mjs evidence-pack.zip
node dist/pactograph-check.mjs "Agreement (signed).pdf" proof.zip --json      # the full report as JSON
node dist/pactograph-check.mjs "Agreement (signed).pdf" proof.zip --offline   # no requests at all
```

Exit code: `0` unaltered, `1` does not match, `2` incomplete (for example, no proof file given).

### As a library

```js
import { checkFiles } from './dist/pactograph-checker.mjs';
const report = await checkFiles([{ name: 'signed.pdf', bytes }, { name: 'proof.zip', bytes: proofBytes }]);
console.log(report.summary.text);
```

### By hand, with no code of ours at all

Every step can be done with free tools: `shasum`, the OpenTimestamps client (`ots verify`), `openssl ts -verify`, and
`rekor-cli` or search.sigstore.dev. The proof file's own README.txt lists the exact commands for that agreement, and
[FORMAT.md](FORMAT.md) describes every part of the proof file so you can write your own checker.

## Try it on the samples

[`samples/`](samples/) holds a real signed sample agreement made with made-up names, its proof file, its evidence pack, and
a copy with one character changed:

```bash
node dist/pactograph-check.mjs samples/sample-signed.pdf samples/sample-proof.zip     # unaltered
node dist/pactograph-check.mjs samples/sample-altered.pdf samples/sample-proof.zip    # does not match
```

## Build from source

```bash
npm install
npm run build      # dist/checker.html, dist/pactograph-check.mjs, dist/pactograph-checker.mjs
npm test
```

The source is in `src/`: `check.ts` (the proof file), `ots.ts` (OpenTimestamps), `tsa.ts` and `cms.ts` (time stamps and
their signatures), `rekor.ts` (the Sigstore entry), `seal.ts` (the PDF seal), `record.ts` (the record chain),
`merkle.ts` (the combined fingerprint), `explorers.ts` (the Bitcoin explorers). It uses only Web Crypto, so the same code
runs in browsers, Node.js and Cloudflare Workers.

## Versions

The version is in [`VERSION`](VERSION) and each release is tagged (`v1.0.0`, `v1.1.0` …). Pactograph vendors a tagged commit of this
repository and shows that version and commit on its check page and in every offline checker, with a link to the commit.

A product of Thothica. Apache License 2.0.
