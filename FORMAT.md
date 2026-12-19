# The Pactograph proof format

Everything needed to check a Pactograph agreement yourself, or to write your own checker. Format version:
`pactograph-proof/1`.

## The idea in one paragraph

Each document's fingerprint (SHA-256 of the PDF) is mixed with a secret random value (32 bytes) to make a **leaf**.
Every few minutes Pactograph combines all new leaves into one **combined fingerprint** (the root of a Merkle tree) and
sends only that root to the outside witnesses: OpenTimestamps calendars (which write it into Bitcoin), two RFC 3161
time-stamp authorities (FreeTSA, DigiCert) and the Sigstore (Rekor) public log. The public records therefore show only
roots, which reveal nothing about any document. The **proof file** holds, for each document, its secret value and the path
from its leaf to the root, plus every witness's answer, so the parties can link their PDF to the public records.

Each agreement is witnessed twice: the original **as sent** for signing (stage `sent`) and the sealed **signed** copy
(stage `signed`).

## The proof file (`… - proof.zip`)

A plain zip (stored, no compression; UTF-8 names):

| Path | What it is |
| --- | --- |
| `README.txt` | Plain steps for checking this agreement with free tools, filled in with its values |
| `proof.json` | Described below |
| `<file name>.pdf.ots` | A standard detached OpenTimestamps proof for that PDF (one per stage) |
| `<stage>/combined-fingerprint.bin` | The root: 32 bytes |
| `<stage>/timestamp-<authority>.tsr` | Each RFC 3161 TimeStampResp, exactly as the authority sent it (DER) |
| `<stage>/sigstore-entry.json` | The Rekor entry as the log returned it: `{ "<uuid>": { body, integratedTime, logID, logIndex, verification } }` |
| `pactograph-log-key.pem` | The public key of the log entries' signatures (also in this repository's `certs/`: `pactograph-log-key-production.pem` for pactograph.com, `pactograph-log-key-preview.pem` for the preview) |

## `proof.json`

```jsonc
{
  "format": "pactograph-proof/1",
  "about": "…a plain sentence…",
  "agreement": { "id": "ag_…", "title": "…" },
  "stages": [
    {
      "stage": "signed",                       // or "sent"
      "file": "Title (signed).pdf",            // the file name the PDF was downloaded as
      "fingerprint": "<64 hex>",               // SHA-256 of the PDF
      "salt": "<64 hex>",                      // the secret value (32 bytes)
      "leaf": "<64 hex>",                      // SHA-256(fingerprint bytes ‖ salt bytes)
      "path": [["R", "<64 hex>"], ["L", "<64 hex>"]],
      "root": "<64 hex>",                      // the combined fingerprint
      "queuedAt": "ISO 8601", "batchedAt": "ISO 8601",
      "bitcoin": { "status": "pending|done|queued|failed", "file": "Title (signed).pdf.ots", "calendars": ["…"], "blockHeight": 930000, "blockTime": "ISO 8601" },
      "timestamps": [
        { "authority": "FreeTSA", "url": "https://freetsa.org/tsr", "caCertificate": "https://freetsa.org/files/cacert.pem", "status": "done", "time": "ISO 8601", "file": "signed/timestamp-freetsa.tsr" }
      ],
      "log": { "status": "done", "logIndex": 4485147169, "uuid": "…", "integratedTime": "ISO 8601", "url": "https://search.sigstore.dev/?logIndex=…", "covers": "SHA-256 of combined-fingerprint.bin", "file": "signed/sigstore-entry.json" }
    }
  ],
  "madeAt": "ISO 8601",
  "howToCheck": "README.txt, or https://pactograph.com/how-the-proof-works"
}
```

The statuses in `proof.json` are what Pactograph knew when the file was made. A checker checks the files themselves and
need not trust them.

## The combined fingerprint (Merkle tree)

```
leaf = SHA-256( fingerprint (32 bytes) ‖ salt (32 bytes) )
node = SHA-256( left (32 bytes) ‖ right (32 bytes) )
```

The leaves of a batch are sorted by value (bytewise) and paired left to right, level by level. An odd one out at the end
of a level is carried up unchanged. With one leaf, the root is the leaf. A path lists, from the leaf up, each sibling and
its side: `["R", s]` means `next = SHA-256(current ‖ s)`, `["L", s]` means `next = SHA-256(s ‖ current)`. The last value
must equal `root`.

By hand:

```bash
printf '%s%s' <fingerprint> <salt> | xxd -r -p | shasum -a 256        # the leaf
printf '%s%s' <current> <sibling> | xxd -r -p | shasum -a 256         # an "R" step ("L": sibling first)
```

## Bitcoin: the `.ots` file

A standard [OpenTimestamps](https://opentimestamps.org) detached proof for the PDF:

```
SHA-256(file) → append(salt) → sha256 → for each path step: append(sibling) or prepend(sibling), then sha256
              → (the root) → each calendar's operations → attestations
```

An attestation is either a calendar's promise (pending) or a Bitcoin block header attestation (block height). For a
Bitcoin attestation, the message at that point is the block's merkle root in internal byte order: reversed and written as
hex, it equals the `merkle_root` that block explorers show for that height. Check with `ots verify <file>.pdf.ots` (with
your own Bitcoin node), on opentimestamps.org, or with this checker (which asks blockstream.info and mempool.space).

## The time stamps (RFC 3161)

The request Pactograph sends: `TimeStampReq { version 1, messageImprint { SHA-256, <the root itself> }, nonce, certReq TRUE }`.
So the time stamp's message imprint **is the root** (not a hash of it). Check with the authority's root certificate:

```bash
openssl ts -verify -digest <root> -in signed/timestamp-freetsa.tsr -CAfile freetsa-root-ca.pem
openssl ts -verify -digest <root> -in signed/timestamp-digicert.tsr -CAfile digicert-trusted-root-g4.pem
```

The root certificates are in `certs/` (downloaded from https://freetsa.org/files/cacert.pem and
https://cacerts.digicert.com/DigiCertTrustedRootG4.crt.pem). This checker pins the SHA-256 of their public keys.

## The Sigstore log entry (Rekor)

Kind `hashedrekord`. The artifact is the root's **32 bytes** (`combined-fingerprint.bin`), so the entry records
`SHA-256(root bytes)` and Pactograph's ECDSA P-256 / SHA-256 signature over the root bytes, with the public key. Check:

```bash
shasum -a 256 signed/combined-fingerprint.bin           # must equal the entry's spec.data.hash.value
rekor-cli get --log-index <logIndex>                     # or https://search.sigstore.dev/?logIndex=<logIndex>
openssl dgst -sha256 -verify pactograph-log-key.pem -signature sig.der signed/combined-fingerprint.bin
```

(`sig.der` is the entry's `spec.signature.content`, base64-decoded.)

## The PDF seal

The signed PDF's last signature (an incremental update) is a detached CMS SignedData (`adbe.pkcs7.detached`): SHA-256
over `/ByteRange` (the whole file except the `/Contents` hex string), RSA PKCS #1 v1.5 over the signed attributes
(content type, signing time, message digest, signing certificate v2), with Pactograph's self-signed certificate included.
The published certificates are in `certs/`: `pactograph-seal-production.pem` (CN "Pactograph document seal",
pactograph.com) and `pactograph-seal-preview.pem` (the preview). PDF readers show the seal as intact and the signer
as not on their trusted list (it is not an Adobe-trusted certificate). `pdfsig` from Poppler also checks it.

## The evidence pack

A zip with `README.txt`, the original PDF, the signed PDF, `certificate.pdf` (the certificate pages on their own),
`proof/…` (the proof file's contents), `record/record.txt` and `record/record.json`, `consent/<n> <name>.txt` (the exact
notice and consent wording each signer agreed to, with its version and SHA-256) and `check-offline.html`.

### `record/record.json`

```jsonc
{
  "format": "pactograph-record/1",
  "agreement": { "id": "…", "title": "…", "status": "completed", "sentAt": 0, "completedAt": 0, "originalSha256": "…", "signedSha256": "…" },
  "chain": "intact",
  "hashRule": "…",
  "steps": [ { "seq": 1, "agreement_id": "…", "workspace_id": "…", "signer_id": null, "actor": "user:…", "type": "created",
               "at": 0, "ip": "…", "user_agent": "…", "device": "…", "country": "…", "city": "…", "detail": "{…}" or null,
               "prev_hash": null, "hash": "<64 hex>", "actorName": "…" } ]
}
```

Each step's hash (hex):

```
SHA-256( JSON.stringify([ 'pactograph:event:v1', prev_hash ?? '', agreement_id, workspace_id, seq, signer_id ?? null,
                          actor, type, at, ip ?? null, user_agent ?? null, device ?? null, country ?? null, city ?? null,
                          detail ?? null ]) )
```

`seq` runs 1, 2, 3 … and each step's `prev_hash` is the hash of the step before (null for the first). The last step's hash
is the record's latest fingerprint, which Pactograph witnesses daily in the same way as documents.

### `access/access.json`

The access history: every open, preview or download of the agreement's files (the original document, the signed copy,
the evidence pack, the proof file, the certificate), with who (`who_kind`: member, signer, key or staff, with their id,
name and email, or the key's name), the action, the file, how it was reached (`via`), the device and network, and for
Thothica staff the reason and its reference. Its own chain, like the record:

```jsonc
{ "format": "pactograph-access/1", "agreement": { "id": "…", "title": "…" }, "chain": "intact", "hashRule": "…",
  "entries": [ { "seq": 1, "agreement_id": "…", "workspace_id": "…", "at": 0, "action": "download", "file": "proof",
                 "via": "app", "who_kind": "member", "who_id": "…", "who_name": "…", "who_email": "…", "key_id": null,
                 "key_name": null, "reason": null, "reference": null, "held_until": null, "ip": "…", "user_agent": "…",
                 "device": "…", "country": "…", "city": "…", "prev_hash": null, "hash": "<64 hex>" } ] }
```

```
SHA-256( JSON.stringify([ 'pactograph:access:v1', prev_hash ?? '', agreement_id, workspace_id, seq, at, action, file, via,
                          who_kind, who_id, who_name, who_email, key_id, key_name, reason, reference, held_until, ip,
                          user_agent, device, country, city ]) )        (hex; every missing value is null)
```

The latest entry's hash is witnessed daily with the outside proofs. An entry held from view by a legal order is not in the
pack until the hold ends (nor anything after it), so the chain in the file can always be checked from the file alone.
