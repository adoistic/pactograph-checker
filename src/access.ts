// The access history of an agreement (access/access.json in an evidence pack): every open, preview or download of its
// files. Like the record, each entry carries the fingerprint of the one before it. The rule, exactly as Pactograph
// computes it:
//
//   hash = SHA-256( JSON.stringify([ 'pactograph:access:v1', prev_hash ?? '', agreement_id, workspace_id, seq, at,
//                    who_kind, who_id, who_label, how, what, reason_kind, reason_ref, held_until,
//                    ip, user_agent, device, country, city ]) )   (hex; missing values are null)
import { sha256, toHex, utf8 } from './bytes';

export type AccessEntryRow = {
  agreement_id: string;
  workspace_id: string;
  seq: number;
  at: number;
  who_kind: string;
  who_id: string;
  who_label: string;
  how: string;
  what?: string | null;
  reason_kind?: string | null;
  reason_ref?: string | null;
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
    e.who_kind,
    e.who_id,
    e.who_label,
    e.how,
    e.what ?? null,
    e.reason_kind ?? null,
    e.reason_ref ?? null,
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
