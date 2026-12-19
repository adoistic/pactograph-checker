// RFC 3161 time stamps: the request Pactograph sends (a hand-built DER TimeStampReq over the combined fingerprint) and
// what it reads back from the response (granted?, the time, that it covers our fingerprint and nonce). The response is
// kept exactly as received, so anyone can check it with `openssl ts -verify -digest <root> -in <file>.tsr …`.
import { randomBytes, toHex } from './bytes';
import { TAG, children, content, expect, integer, integerValue, nul, oid, oidToString, parseTime, readTlv, sameInteger, smallInt, tlv, type Tlv } from './der';

export const OID_SHA256 = '2.16.840.1.101.3.4.2.1';
export const OID_SHA384 = '2.16.840.1.101.3.4.2.2';
export const OID_SHA512 = '2.16.840.1.101.3.4.2.3';
export const OID_SIGNED_DATA = '1.2.840.113549.1.7.2';
export const OID_TST_INFO = '1.2.840.113549.1.9.16.1.4';

export type TimeStampRequest = { der: Uint8Array; nonce: Uint8Array };

/** TimeStampReq { version 1, messageImprint { sha256, digest }, nonce, certReq TRUE }. */
export function timeStampRequest(digest: Uint8Array, nonce: Uint8Array = randomBytes(8)): TimeStampRequest {
  if (digest.length !== 32) throw new Error('tsa: a SHA-256 digest is expected');
  const n = new Uint8Array(nonce);
  n[0]! &= 0x7f; // a positive number
  if (n[0] === 0) n[0] = 1;
  const imprint = tlv(TAG.SEQUENCE, tlv(TAG.SEQUENCE, oid(OID_SHA256), nul()), tlv(TAG.OCTET_STRING, digest));
  const der = tlv(TAG.SEQUENCE, smallInt(1), imprint, integer(n), new Uint8Array([0x01, 0x01, 0xff]));
  return { der, nonce: n };
}

export type TimeStampInfo = {
  /** 0 granted, 1 granted with modifications, 2 rejection … */
  status: number;
  genTime: number;
  hashAlgorithm: string;
  hashedMessage: string;
  nonce: string | null;
  serial: string;
  policy: string;
  /** Where the token (ContentInfo) sits inside the response. */
  token: Uint8Array;
};

function tstInfoFrom(buf: Uint8Array, token: Tlv): { info: Uint8Array } {
  const ci = children(buf, expect(token, TAG.SEQUENCE, 'ContentInfo'));
  if (oidToString(content(buf, expect(ci[0], TAG.OID, 'contentType'))) !== OID_SIGNED_DATA) throw new Error('tsa: not signed data');
  const explicit = expect(ci[1], 0xa0, '[0]');
  const sd = children(buf, expect(children(buf, explicit)[0], TAG.SEQUENCE, 'SignedData'));
  const encap = children(buf, expect(sd[2], TAG.SEQUENCE, 'EncapsulatedContentInfo'));
  if (oidToString(content(buf, expect(encap[0], TAG.OID, 'eContentType'))) !== OID_TST_INFO) throw new Error('tsa: not a time-stamp token');
  const octets = expect(children(buf, expect(encap[1], 0xa0, '[0] eContent'))[0], TAG.OCTET_STRING, 'eContent');
  return { info: content(buf, octets) };
}

/** Reads a TimeStampResp (DER). Throws when it is not one. */
export function readTimeStampResponse(der: Uint8Array): TimeStampInfo {
  const top = expect(readTlv(der, 0), TAG.SEQUENCE, 'TimeStampResp');
  if (top.end !== der.length) throw new Error('tsa: trailing bytes');
  const parts = children(der, top);
  const statusInfo = children(der, expect(parts[0], TAG.SEQUENCE, 'PKIStatusInfo'));
  const status = parseInt(toHex(integerValue(der, expect(statusInfo[0], TAG.INTEGER, 'status'))) || '0', 16);
  if (status > 1) throw new Error(`tsa: refused (status ${status})`);
  const token = parts[1];
  if (!token) throw new Error('tsa: no token');
  const { info } = tstInfoFrom(der, token);
  const t = children(info, expect(readTlv(info, 0), TAG.SEQUENCE, 'TSTInfo'));
  let i = 0;
  expect(t[i++], TAG.INTEGER, 'version');
  const policy = oidToString(content(info, expect(t[i++], TAG.OID, 'policy')));
  const imprint = children(info, expect(t[i++], TAG.SEQUENCE, 'messageImprint'));
  const alg = oidToString(content(info, expect(children(info, expect(imprint[0], TAG.SEQUENCE, 'algorithm'))[0], TAG.OID, 'algorithm oid')));
  const hashed = content(info, expect(imprint[1], TAG.OCTET_STRING, 'hashedMessage'));
  const serial = toHex(integerValue(info, expect(t[i++], TAG.INTEGER, 'serialNumber')));
  const genTime = parseTime(expect(t[i++], TAG.GENERALIZED_TIME, 'genTime'), info);
  let nonce: string | null = null;
  for (; i < t.length; i++) {
    if (t[i]!.tag === TAG.INTEGER) {
      nonce = toHex(integerValue(info, t[i]!));
      break;
    }
  }
  return { status, genTime, hashAlgorithm: alg, hashedMessage: toHex(hashed), nonce, serial, policy, token: token.bytes };
}

/** Reads a response and checks it is granted and covers exactly our digest (and our nonce, when given). */
export function acceptTimeStampResponse(der: Uint8Array, digest: Uint8Array, nonce?: Uint8Array): TimeStampInfo {
  const info = readTimeStampResponse(der);
  if (info.hashAlgorithm !== OID_SHA256) throw new Error('tsa: not SHA-256');
  if (info.hashedMessage !== toHex(digest)) throw new Error('tsa: the time stamp is for something else');
  if (nonce && (!info.nonce || !sameInteger(hexBytes(info.nonce), nonce))) throw new Error('tsa: the nonce does not match');
  return info;
}

function hexBytes(h: string): Uint8Array {
  const s = h.length % 2 ? `0${h}` : h;
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16);
  return out;
}
