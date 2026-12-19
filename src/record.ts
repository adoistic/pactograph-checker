// The step-by-step record of an agreement (record/record.json in an evidence pack). Each step carries the fingerprint of
// the one before it, so a changed, removed or reordered step shows up. The rule, exactly as Pactograph computes it:
//
//   hash = SHA-256( JSON.stringify([ 'pactograph:event:v1', prev_hash ?? '', agreement_id, workspace_id, seq, signer_id,
//                                    actor, type, at, ip, user_agent, device, country, city, detail ]) )   (hex)
//
// (missing values are null; detail is the step's detail as stored: a JSON string, or null)
import { sha256, toHex, utf8 } from './bytes';

export type RecordStep = {
  agreement_id: string;
  workspace_id: string;
  seq: number;
  signer_id?: string | null;
  actor: string;
  type: string;
  at: number;
  ip?: string | null;
  user_agent?: string | null;
  device?: string | null;
  country?: string | null;
  city?: string | null;
  detail?: string | null;
  prev_hash?: string | null;
  hash: string;
};

export type RecordCheck =
  | { state: 'intact'; steps: number; head: string; detail: string }
  | { state: 'broken'; steps: number; brokenAt: number; reason: 'seq' | 'prev_hash' | 'hash'; detail: string }
  | { state: 'unreadable'; detail: string };

export function stepHashInput(e: RecordStep): string {
  return JSON.stringify([
    'pactograph:event:v1',
    e.prev_hash ?? '',
    e.agreement_id,
    e.workspace_id,
    e.seq,
    e.signer_id ?? null,
    e.actor,
    e.type,
    e.at,
    e.ip ?? null,
    e.user_agent ?? null,
    e.device ?? null,
    e.country ?? null,
    e.city ?? null,
    e.detail ?? null,
  ]);
}

export async function stepHash(e: RecordStep): Promise<string> {
  return toHex(await sha256(utf8(stepHashInput(e))));
}

/** Checks a record.json (pactograph-record/1): every step's fingerprint and the chain between them. */
export async function checkRecord(json: unknown): Promise<RecordCheck> {
  const r = json as { format?: string; steps?: RecordStep[] } | null;
  if (!r || r.format !== 'pactograph-record/1' || !Array.isArray(r.steps) || r.steps.length === 0) return { state: 'unreadable', detail: 'This is not a Pactograph record.' };
  const steps = [...r.steps].sort((a, b) => a.seq - b.seq);
  let prev: string | null = null;
  for (let i = 0; i < steps.length; i++) {
    const s = steps[i]!;
    if (s.seq !== i + 1) return { state: 'broken', steps: steps.length, brokenAt: s.seq, reason: 'seq', detail: `A step is missing before step ${s.seq}.` };
    if ((s.prev_hash ?? null) !== prev) return { state: 'broken', steps: steps.length, brokenAt: s.seq, reason: 'prev_hash', detail: `Step ${s.seq} does not follow from the step before it.` };
    if ((await stepHash(s)) !== s.hash) return { state: 'broken', steps: steps.length, brokenAt: s.seq, reason: 'hash', detail: `Step ${s.seq} was changed after it was recorded.` };
    prev = s.hash;
  }
  return { state: 'intact', steps: steps.length, head: prev!, detail: `All ${steps.length} steps are intact, each following from the one before it.` };
}
