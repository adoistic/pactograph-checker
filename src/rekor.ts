// The Sigstore public log (Rekor, https://rekor.sigstore.dev, run by the Linux Foundation; append-only). Pactograph adds
// a "hashedrekord" entry for each batch: the artifact is the combined fingerprint's 32 bytes, so the entry records
// SHA-256 of those bytes and Pactograph's ECDSA P-256 signature over them. This file only reads and checks entries.
import { ab, fromBase64, sha256, toHex } from './bytes';
import { ecdsaDerToP1363 } from './der';

export const REKOR = 'https://rekor.sigstore.dev';
export const rekorSearchUrl = (logIndex: number) => `https://search.sigstore.dev/?logIndex=${logIndex}`;
export const rekorEntryUrl = (logIndex: number) => `${REKOR}/api/v1/log/entries?logIndex=${logIndex}`;

export type RekorEntry = {
  uuid: string;
  logIndex: number;
  integratedTime: number; // seconds
  logID: string;
  body: string; // base64 of the canonical entry
  /** The public key (PEM) the entry's signature was made with. */
  publicKeyPem: string | null;
  signature: Uint8Array | null;
  verification?: { inclusionProof?: { logIndex: number; rootHash: string; treeSize: number; hashes: string[]; checkpoint?: string }; signedEntryTimestamp?: string };
};

/** Reads a Rekor answer ({ "<uuid>": entry }) and checks the entry records exactly SHA-256(root). */
export async function acceptRekorEntry(json: unknown, root: Uint8Array): Promise<RekorEntry> {
  if (!json || typeof json !== 'object') throw new Error('rekor: not an entry');
  const pairs = Object.entries(json as Record<string, unknown>);
  if (pairs.length !== 1) throw new Error('rekor: expected one entry');
  const [uuid, raw] = pairs[0]! as [string, Record<string, unknown>];
  if (!/^[0-9a-f]{64,80}$/.test(uuid) || !raw || typeof raw !== 'object') throw new Error('rekor: bad entry');
  const logIndex = raw.logIndex;
  const integratedTime = raw.integratedTime;
  if (typeof logIndex !== 'number' || typeof integratedTime !== 'number' || typeof raw.body !== 'string') throw new Error('rekor: bad entry');
  const body = JSON.parse(new TextDecoder().decode(fromBase64(raw.body))) as {
    kind?: string;
    spec?: { data?: { hash?: { algorithm?: string; value?: string } }; signature?: { content?: string; publicKey?: { content?: string } } };
  };
  const expected = toHex(await sha256(root));
  if (body.kind !== 'hashedrekord' || body.spec?.data?.hash?.algorithm !== 'sha256' || body.spec.data.hash.value !== expected) throw new Error('rekor: the entry is for something else');
  const pk = body.spec.signature?.publicKey?.content;
  const sig = body.spec.signature?.content;
  return {
    uuid,
    logIndex,
    integratedTime,
    logID: String(raw.logID ?? ''),
    body: raw.body,
    publicKeyPem: pk ? new TextDecoder().decode(fromBase64(pk)) : null,
    signature: sig ? fromBase64(sig) : null,
    verification: raw.verification as RekorEntry['verification'],
  };
}

const der = (pem: string) => fromBase64(pem.replace(/-----[A-Z ]+-----/g, '').replace(/\s+/g, ''));

/** Whether the entry's signature over the root checks out with its public key (ECDSA P-256, SHA-256). */
export async function rekorSignatureOk(entry: RekorEntry, root: Uint8Array): Promise<boolean> {
  if (!entry.publicKeyPem || !entry.signature) return false;
  try {
    const key = await crypto.subtle.importKey('spki', ab(der(entry.publicKeyPem)), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
    return await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, ab(ecdsaDerToP1363(entry.signature, 32)), ab(root));
  } catch {
    return false;
  }
}

/** Whether two PEM public keys are the same key. */
export function samePublicKey(a: string, b: string): boolean {
  try {
    return toHex(der(a)) === toHex(der(b));
  } catch {
    return false;
  }
}
