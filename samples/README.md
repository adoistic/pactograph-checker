# Samples

Real files from Pactograph's preview, made by made-up people (the sender is a test account at example.com, the signers
are Amazon mailbox-simulator addresses, the companies and wording are invented). The steps were taken by an automated
script running on Cloudflare's network, so the record shows a Cloudflare network address and data centre, not anyone's.

| File | What it is | What the checker says |
| --- | --- | --- |
| `sample-signed.pdf` | The signed copy, sealed by Pactograph (preview certificate) | With the proof file: **unaltered since it was recorded on** 19 Dec 2026, 10:05:23 UTC. The seal checks out. |
| `sample-proof.zip` | Its proof file: proof.json, the OpenTimestamps files, both time stamps, the Sigstore entry | Every outside record checks out on its own (Bitcoin: pending until the block is confirmed, then recorded). |
| `sample-evidence-pack.zip` | The whole evidence pack: both PDFs, the certificate, the proof file, the step-by-step record, the consent wording | Unaltered, and all 20 steps of the record intact. |
| `sample-altered.pdf` | The signed copy with **one character** changed (one hex digit of the file identifier near the end of the file) | **Does not match**, and its seal reports that the file was changed after sealing. |

Try them:

```bash
node dist/pactograph-check.mjs samples/sample-signed.pdf samples/sample-proof.zip
node dist/pactograph-check.mjs samples/sample-altered.pdf samples/sample-proof.zip
node dist/pactograph-check.mjs samples/sample-evidence-pack.zip
```

or open `dist/checker.html` and drop them in.

The Bitcoin proof in `sample-proof.zip` was made the moment the agreement was signed, so it says "pending" until the
OpenTimestamps calendars put it in a Bitcoin block (a few hours). Pactograph's own copy of the proof file is upgraded
when that happens: download it again from https://pactograph.thothica.workers.dev/sample/proof.zip, or run
`ots upgrade` on the `.ots` files.
