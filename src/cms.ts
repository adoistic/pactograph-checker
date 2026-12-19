// Checking an RFC 3161 time stamp's signature (CMS SignedData), the way `openssl ts -verify` does: the signed
// attributes carry the digest of the TSTInfo, the signer's certificate signs them, and every certificate up the chain
// is signed by the next, ending at a key we know belongs to the authority (pinned below, from the authorities' own
// sites: https://freetsa.org/files/cacert.pem, https://cacerts.digicert.com/DigiCertTrustedRootG4.crt.pem).
import { ab, equalBytes, sha256, toHex } from './bytes';
import { TAG, children, content, ecdsaDerToP1363, expect, oidToString, readTlv, sameInteger, type Tlv } from './der';
import { OID_SIGNED_DATA, OID_TST_INFO } from './tsa';

/** SHA-256 of each trusted root's SubjectPublicKeyInfo (DER). */
export const TSA_ROOT_KEYS: Record<string, string> = {
  '52c54ba340885605314daa1857c8763b94087d05c636092938d4e2d1818e99b5': 'FreeTSA Root CA',
  '59df317bfa9f4f0ab7ca514d7772296aa2c765b87664d08b96e57399e364729c': 'DigiCert Trusted Root G4',
};

export const HASH_BY_OID: Record<string, string> = {
  '2.16.840.1.101.3.4.2.1': 'SHA-256',
  '2.16.840.1.101.3.4.2.2': 'SHA-384',
  '2.16.840.1.101.3.4.2.3': 'SHA-512',
  '1.3.14.3.2.26': 'SHA-1',
};
const RSA_SIG: Record<string, string> = { '1.2.840.113549.1.1.11': 'SHA-256', '1.2.840.113549.1.1.12': 'SHA-384', '1.2.840.113549.1.1.13': 'SHA-512', '1.2.840.113549.1.1.5': 'SHA-1' };
const ECDSA_SIG: Record<string, string> = { '1.2.840.10045.4.3.2': 'SHA-256', '1.2.840.10045.4.3.3': 'SHA-384', '1.2.840.10045.4.3.4': 'SHA-512' };
const CURVES: Record<string, { name: string; size: number }> = { '1.2.840.10045.3.1.7': { name: 'P-256', size: 32 }, '1.3.132.0.34': { name: 'P-384', size: 48 }, '1.3.132.0.35': { name: 'P-521', size: 66 } };
const OID_RSA = '1.2.840.113549.1.1.1';
const OID_EC = '1.2.840.10045.2.1';
const OID_MESSAGE_DIGEST = '1.2.840.113549.1.9.4';
const OID_CN = '2.5.4.3';

export type Cert = { der: Uint8Array; tbs: Uint8Array; sigAlg: string; sig: Uint8Array; serial: Uint8Array; issuer: Uint8Array; subject: Uint8Array; spki: Uint8Array; cn: string | null; notBefore: number; notAfter: number };

export function parseCert(buf: Uint8Array, t: Tlv): Cert {
  const [tbsT, algT, sigT] = children(buf, expect(t, TAG.SEQUENCE, 'Certificate'));
  const tbs = children(buf, expect(tbsT, TAG.SEQUENCE, 'TBSCertificate'));
  let i = 0;
  if (tbs[0]!.tag === 0xa0) i++; // version
  const serial = content(buf, expect(tbs[i++], TAG.INTEGER, 'serial'));
  i++; // signature algorithm
  const issuer = tbs[i++]!.bytes;
  const validity = children(buf, expect(tbs[i++], TAG.SEQUENCE, 'validity'));
  const subjectT = tbs[i++]!;
  const spki = expect(tbs[i++], TAG.SEQUENCE, 'SubjectPublicKeyInfo').bytes;
  const bit = content(buf, expect(sigT, TAG.BIT_STRING, 'signature'));
  const time = (v: Tlv) => {
    const s = new TextDecoder().decode(content(buf, v));
    const m = v.tag === TAG.UTC_TIME ? /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(s) : /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(s);
    if (!m) return 0;
    const y = v.tag === TAG.UTC_TIME ? (Number(m[1]) < 50 ? 2000 : 1900) + Number(m[1]) : Number(m[1]);
    return Date.UTC(y, Number(m[2]) - 1, Number(m[3]), Number(m[4]), Number(m[5]), Number(m[6]));
  };
  return {
    der: t.bytes,
    tbs: tbsT!.bytes,
    sigAlg: oidToString(content(buf, expect(children(buf, expect(algT, TAG.SEQUENCE, 'algorithm'))[0], TAG.OID, 'algorithm'))),
    sig: bit.subarray(1),
    serial,
    issuer,
    subject: subjectT.bytes,
    spki,
    cn: commonName(buf, subjectT),
    notBefore: time(validity[0]!),
    notAfter: time(validity[1]!),
  };
}

function commonName(buf: Uint8Array, name: Tlv): string | null {
  for (const rdn of children(buf, name)) {
    for (const atv of children(buf, rdn)) {
      const [o, v] = children(buf, atv);
      if (o && v && oidToString(content(buf, o)) === OID_CN) return new TextDecoder().decode(content(buf, v));
    }
  }
  return null;
}

async function importSpki(spki: Uint8Array, hash: string, kind: 'rsa' | 'ecdsa'): Promise<{ key: CryptoKey; size: number }> {
  const s = children(spki, readTlv(spki, 0));
  const alg = children(spki, s[0]!);
  const keyOid = oidToString(content(spki, alg[0]!));
  if (kind === 'rsa') {
    if (keyOid !== OID_RSA) throw new Error('the key is not RSA');
    return { key: await crypto.subtle.importKey('spki', ab(spki), { name: 'RSASSA-PKCS1-v1_5', hash }, false, ['verify']), size: 0 };
  }
  if (keyOid !== OID_EC) throw new Error('the key is not EC');
  const curve = CURVES[oidToString(content(spki, alg[1]!))];
  if (!curve) throw new Error('unsupported curve');
  return { key: await crypto.subtle.importKey('spki', ab(spki), { name: 'ECDSA', namedCurve: curve.name }, false, ['verify']), size: curve.size };
}

/** Verifies `sig` over `data` with the key in `spki`, for a signature algorithm OID (or rsaEncryption + hash OID). */
export async function verifySig(spki: Uint8Array, sigAlg: string, digestAlg: string | null, sig: Uint8Array, data: Uint8Array): Promise<boolean> {
  if (RSA_SIG[sigAlg] || (sigAlg === OID_RSA && digestAlg && HASH_BY_OID[digestAlg])) {
    const hash = RSA_SIG[sigAlg] ?? HASH_BY_OID[digestAlg!]!;
    const { key } = await importSpki(spki, hash, 'rsa');
    return crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, ab(sig), ab(data));
  }
  if (ECDSA_SIG[sigAlg]) {
    const hash = ECDSA_SIG[sigAlg]!;
    const { key, size } = await importSpki(spki, hash, 'ecdsa');
    return crypto.subtle.verify({ name: 'ECDSA', hash }, key, ab(ecdsaDerToP1363(sig, size)), ab(data));
  }
  throw new Error(`unsupported signature algorithm ${sigAlg}`);
}

export type SignatureCheck = { ok: boolean; signer: string | null; root: string | null; detail: string };

/** Checks a TimeStampResp's token signature and its certificate chain up to a pinned authority key. */
export async function verifyTimeStampSignature(der: Uint8Array): Promise<SignatureCheck> {
  const top = children(der, expect(readTlv(der, 0), TAG.SEQUENCE, 'TimeStampResp'));
  const token = top[1];
  if (!token) return { ok: false, signer: null, root: null, detail: 'no token' };
  const ci = children(der, expect(token, TAG.SEQUENCE, 'ContentInfo'));
  if (oidToString(content(der, ci[0]!)) !== OID_SIGNED_DATA) return { ok: false, signer: null, root: null, detail: 'not signed data' };
  const sd = children(der, expect(children(der, expect(ci[1], 0xa0, '[0]'))[0], TAG.SEQUENCE, 'SignedData'));
  const encap = children(der, expect(sd[2], TAG.SEQUENCE, 'encapContentInfo'));
  if (oidToString(content(der, encap[0]!)) !== OID_TST_INFO) return { ok: false, signer: null, root: null, detail: 'not a time-stamp token' };
  const eContent = content(der, expect(children(der, expect(encap[1], 0xa0, 'eContent'))[0], TAG.OCTET_STRING, 'eContent'));
  const certs: Cert[] = [];
  let signerInfos: Tlv | undefined;
  for (const part of sd.slice(3)) {
    if (part.tag === 0xa0) for (const c of children(der, part)) if (c.tag === TAG.SEQUENCE) certs.push(parseCert(der, c));
    if (part.tag === TAG.SET) signerInfos = part;
  }
  if (!signerInfos) return { ok: false, signer: null, root: null, detail: 'no signer' };
  const si = children(der, expect(children(der, signerInfos)[0], TAG.SEQUENCE, 'SignerInfo'));
  const sid = si[1]!;
  const digestAlg = oidToString(content(der, children(der, expect(si[2], TAG.SEQUENCE, 'digestAlgorithm'))[0]!));
  const hash = HASH_BY_OID[digestAlg];
  if (!hash) return { ok: false, signer: null, root: null, detail: 'unsupported digest' };
  const attrsT = si[3]!;
  if (attrsT.tag !== 0xa0) return { ok: false, signer: null, root: null, detail: 'no signed attributes' };
  let messageDigest: Uint8Array | null = null;
  for (const attr of children(der, attrsT)) {
    const [o, vals] = children(der, attr);
    if (o && vals && oidToString(content(der, o)) === OID_MESSAGE_DIGEST) messageDigest = content(der, children(der, vals)[0]!);
  }
  const actual = new Uint8Array(await crypto.subtle.digest(hash, ab(eContent)));
  if (!messageDigest || !equalBytes(messageDigest, actual)) return { ok: false, signer: null, root: null, detail: 'the signed digest does not match the time stamp' };
  const sigAlg = oidToString(content(der, children(der, expect(si[4], TAG.SEQUENCE, 'signatureAlgorithm'))[0]!));
  const signature = content(der, expect(si[5], TAG.OCTET_STRING, 'signature'));
  const signedAttrs = new Uint8Array(attrsT.bytes);
  signedAttrs[0] = 0x31; // the signature covers the attributes as a SET
  // the signer's certificate: by issuer and serial (or try each)
  let signer: Cert | undefined;
  if (sid.tag === TAG.SEQUENCE) {
    const [, serialT] = children(der, sid);
    if (serialT) signer = certs.find((c) => sameInteger(c.serial, content(der, serialT)));
  }
  const candidates = signer ? [signer] : certs;
  let found: Cert | null = null;
  for (const c of candidates) {
    try {
      if (await verifySig(c.spki, sigAlg, digestAlg, signature, signedAttrs)) {
        found = c;
        break;
      }
    } catch {
      /* try the next */
    }
  }
  if (!found) return { ok: false, signer: null, root: null, detail: 'the signature does not match the certificate' };
  // up the chain to a pinned root key
  let cur = found;
  for (let depth = 0; depth < 6; depth++) {
    const pin = TSA_ROOT_KEYS[toHex(await sha256(cur.spki))];
    if (pin) return { ok: true, signer: found.cn, root: pin, detail: `chain ends at ${pin}` };
    const issuer = certs.find((c) => c !== cur && equalBytes(c.subject, cur.issuer));
    if (!issuer) break;
    const tbs = cur.tbs;
    let okLink = false;
    try {
      okLink = await verifySig(issuer.spki, cur.sigAlg, null, cur.sig, tbs);
    } catch {
      okLink = false;
    }
    if (!okLink) return { ok: false, signer: found.cn, root: null, detail: 'a certificate in the chain is not signed by its issuer' };
    cur = issuer;
  }
  // the last certificate may be issued by a pinned root that is not included: check against the pinned keys we know
  return { ok: false, signer: found.cn, root: null, detail: 'the certificate chain does not end at a known time-stamp authority' };
}
