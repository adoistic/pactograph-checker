// The access history of an agreement (access/access.json in an evidence pack): every open, preview or download of its
// files. Like the record, each entry carries the fingerprint of the one before it. The rule, exactly as Pactograph
// computes it:
//
//   hash = SHA-256( JSON.stringify([ 'pactograph:access:v1', prev_hash ?? '', agreement_id, workspace_id, seq, at,
//                    action, file, via, who_kind, who_id, who_name, who_email, key_id, key_name, reason, reference,
//                    held_until, ip, user_agent, device, country, city ]) )   (hex; missing values are null)
import { sha256, toHex, utf8 } from './bytes';

export type AccessEntryRow = {
  agreement_id: string;
  workspace_id: string;
  seq: number;
  at: number;
  /** open | preview | download */
  action: string;
  /** document | signed | evidence | proof | certificate */
  file: string;
  /** app | signing_page | email_link | ai_assistant | staff */
  via: string;
  /** member | signer | key | staff */
  who_kind: string;
  who_id?: string | null;
  who_name?: string | null;
  who_email?: string | null;
  key_id?: string | null;
  key_name?: string | null;
  /** Thothica staff: legal_order | owner_request | security_incident */
  reason?: string | null;
  reference?: string | null;
  held_until?: number | null;
  ip?: string | null;
  user_agent?: string | null;
  device?: string | null;
  country?: string | null;
  city?: string | null;
  prev_hash?: string | null;
  hash: string;
};

export type AccessCheck =
  | { state: 'intact'; entries: number; head: string | null; detail: string }
  | { state: 'broken'; entries: number; brokenAt: number; detail: string }
  | { state: 'unreadable'; detail: string };

export function accessHashInput(e: AccessEntryRow): string {
  return JSON.stringify([
    'pactograph:access:v1',
    e.prev_hash ?? '',
    e.agreement_id,
    e.workspace_id,
    e.seq,
    e.at,
    e.action,
    e.file,
    e.via,
    e.who_kind,
    e.who_id ?? null,
    e.who_name ?? null,
    e.who_email ?? null,
    e.key_id ?? null,
    e.key_name ?? null,
    e.reason ?? null,
    e.reference ?? null,
    e.held_until ?? null,
    e.ip ?? null,
    e.user_agent ?? null,
    e.device ?? null,
    e.country ?? null,
    e.city ?? null,
  ]);
}

/** Checks an access.json (pactograph-access/1): every entry's fingerprint and the chain between them. */
export async function checkAccess(json: unknown): Promise<AccessCheck> {
  const a = json as { format?: string; entries?: AccessEntryRow[] } | null;
  if (!a || a.format !== 'pactograph-access/1' || !Array.isArray(a.entries)) return { state: 'unreadable', detail: 'This is not a Pactograph access history.' };
  const rows = [...a.entries].sort((x, y) => x.seq - y.seq);
  let prev: string | null = null;
  for (let i = 0; i < rows.length; i++) {
    const r = rows[i]!;
    if (r.seq !== i + 1 || (r.prev_hash ?? null) !== prev || toHex(await sha256(utf8(accessHashInput(r)))) !== r.hash) {
      return { state: 'broken', entries: rows.length, brokenAt: r.seq, detail: `Entry ${r.seq} of the access history does not follow from the one before it, or was changed.` };
    }
    prev = r.hash;
  }
  return { state: 'intact', entries: rows.length, head: prev, detail: rows.length ? `All ${rows.length} entries of the access history are intact, each following from the one before it.` : 'No one had opened or downloaded the files when this pack was made.' };
}
