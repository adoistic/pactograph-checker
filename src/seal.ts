// Checking the PDF's seal (worker/pdf/seal.ts makes it): the last signature in the file is a detached CMS SignedData
// over /ByteRange (everything but its own /Contents). It checks out when the digest of those bytes matches the signed
// digest, the signature matches the certificate inside, and the byte ranges cover the whole file (nothing was added
// after sealing). `known` says whether the certificate is one of Pactograph's published seal certificates.
// Pure (Web Crypto only): runs in the Worker, the offline checker and the browser.
import { ab, concat, equalBytes, fromBase64, sha256, toHex } from './bytes';
import { TAG, children, content, expect, oidToString, parseTime, readTlv } from './der';
import { HASH_BY_OID, parseCert, verifySig, type Cert } from './cms';

export type SealCheck = {
  /** ok: sealed, unchanged since · changed: the sealed part checks out but something was added after sealing ·
   *  broken: the file does not match its seal · none: no seal in the file */
  state: 'ok' | 'changed' | 'broken' | 'none';
  signer: string | null;
  signedAt: number | null;
  certSha256: string | null;
  /** The certificate is one of Pactograph's published seal certificates (null when none were given). */
  known: boolean | null;
  detail: string;
};

const OID_SIGNED_DATA = '1.2.840.113549.1.7.2';
const OID_MESSAGE_DIGEST = '1.2.840.113549.1.9.4';
const OID_SIGNING_TIME = '1.2.840.113549.1.9.5';

/** Bytes as Latin-1 text (TextDecoder's latin1 is not available everywhere). */
function latin1(b: Uint8Array): string {
  let out = '';
  for (let i = 0; i < b.length; i += 0x8000) out += String.fromCharCode(...b.subarray(i, i + 0x8000));
  return out;
}

function lastIndexOf(hay: Uint8Array, needle: Uint8Array): number {
  outer: for (let i = hay.length - needle.length; i >= 0; i--) {
    for (let j = 0; j < needle.length; j++) if (hay[i + j] !== needle[j]) continue outer;
    return i;
  }
  return -1;
}

/** SHA-256 (hex) of each PEM certificate's DER: Pactograph's published seal certificates. */
export async function certFingerprints(pems: string[]): Promise<string[]> {
  const out: string[] = [];
  for (const pem of pems) {
    for (const m of pem.matchAll(/-----BEGIN CERTIFICATE-----([\s\S]+?)-----END CERTIFICATE-----/g)) out.push(toHex(await sha256(fromBase64(m[1]!.replace(/\s+/g, '')))));
  }
  return out;
}

export async function checkPdfSeal(pdf: Uint8Array, knownCertSha256: string[] = []): Promise<SealCheck> {
  const none: SealCheck = { state: 'none', signer: null, signedAt: null, certSha256: null, known: null, detail: 'This PDF has no seal.' };
  const at = lastIndexOf(pdf, new TextEncoder().encode('/ByteRange'));
  if (at < 0) return none;
  const window = latin1(pdf.subarray(at, Math.min(pdf.length, at + 200)));
  const m = /^\/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]/.exec(window);
  if (!m) return { ...none, state: 'broken', detail: 'The seal cannot be read.' };
  const [a, b, c, d] = [m[1], m[2], m[3], m[4]].map(Number) as [number, number, number, number];
  if (a + b > c || c + d > pdf.length || pdf[a + b] !== 0x3c || pdf[c - 1] !== 0x3e) return { ...none, state: 'broken', detail: 'The file does not match its seal: its parts have moved.' };
  const hex = latin1(pdf.subarray(a + b + 1, c - 1)).replace(/\s+/g, '');
  if (!/^[0-9a-fA-F]*$/.test(hex) || hex.length < 4) return { ...none, state: 'broken', detail: 'The seal cannot be read.' };
  const padded = new Uint8Array(hex.length / 2);
  for (let i = 0; i < padded.length; i++) padded[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  try {
    const top = readTlv(padded, 0);
    const cms = padded.subarray(0, top.end);
    const ci = children(cms, expect(readTlv(cms, 0), TAG.SEQUENCE, 'ContentInfo'));
    if (oidToString(content(cms, ci[0]!)) !== OID_SIGNED_DATA) throw new Error('not signed data');
    const sd = children(cms, expect(children(cms, expect(ci[1], 0xa0, '[0]'))[0], TAG.SEQUENCE, 'SignedData'));
    const certs: Cert[] = [];
    let signerInfos: ReturnType<typeof readTlv> | undefined;
    for (const part of sd.slice(3)) {
      if (part.tag === 0xa0) for (const x of children(cms, part)) if (x.tag === TAG.SEQUENCE) certs.push(parseCert(cms, x));
      if (part.tag === TAG.SET) signerInfos = part;
    }
    if (!signerInfos || certs.length === 0) throw new Error('no signer');
    const si = children(cms, expect(children(cms, signerInfos)[0], TAG.SEQUENCE, 'SignerInfo'));
    const digestAlg = oidToString(content(cms, children(cms, expect(si[2], TAG.SEQUENCE, 'digestAlgorithm'))[0]!));
    const hash = HASH_BY_OID[digestAlg];
    if (!hash) throw new Error('unsupported digest');
    const attrsT = expect(si[3], 0xa0, 'signed attributes');
    let messageDigest: Uint8Array | null = null;
    let signedAt: number | null = null;
    for (const attr of children(cms, attrsT)) {
      const [o, vals] = children(cms, attr);
      if (!o || !vals) continue;
      const id = oidToString(content(cms, o));
      const v = children(cms, vals)[0];
      if (id === OID_MESSAGE_DIGEST && v) messageDigest = content(cms, v);
      if (id === OID_SIGNING_TIME && v) signedAt = parseTime(v, cms);
    }
    const signed = concat(pdf.subarray(a, a + b), pdf.subarray(c, c + d));
    const actual = new Uint8Array(await crypto.subtle.digest(hash, ab(signed)));
    if (!messageDigest || !equalBytes(messageDigest, actual)) return { state: 'broken', signer: null, signedAt, certSha256: null, known: null, detail: 'The file does not match its seal: it was changed after it was sealed.' };
    const sigAlg = oidToString(content(cms, children(cms, expect(si[4], TAG.SEQUENCE, 'signatureAlgorithm'))[0]!));
    const signature = content(cms, expect(si[5], TAG.OCTET_STRING, 'signature'));
    const attrs = new Uint8Array(attrsT.bytes);
    attrs[0] = 0x31;
    let cert: Cert | null = null;
    for (const x of certs) {
      if (await verifySig(x.spki, sigAlg, digestAlg, signature, attrs).catch(() => false)) {
        cert = x;
        break;
      }
    }
    if (!cert) return { state: 'broken', signer: null, signedAt, certSha256: null, known: null, detail: 'The seal\'s signature does not match its certificate.' };
    const certSha256 = toHex(await sha256(cert.der));
    const known = knownCertSha256.length ? knownCertSha256.includes(certSha256) : null;
    const who = cert.cn ?? 'an unnamed certificate';
    const whenText = signedAt ? ` on ${new Date(signedAt).toUTCString().replace('GMT', 'UTC')}` : '';
    if (a !== 0 || c + d !== pdf.length) {
      return { state: 'changed', signer: cert.cn, signedAt, certSha256, known, detail: `The sealed part checks out (sealed by ${who}${whenText}), but something was added to the file after it was sealed.` };
    }
    return {
      state: 'ok',
      signer: cert.cn,
      signedAt,
      certSha256,
      known,
      detail: known === false ? `Sealed by ${who}${whenText}, which is not one of Pactograph's seal certificates.` : `Sealed by ${who}${whenText}; the file has not changed since it was sealed.`,
    };
  } catch (err) {
    return { ...none, state: 'broken', detail: `The seal cannot be read (${(err as Error).message}).` };
  }
}
