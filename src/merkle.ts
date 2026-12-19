// The combined fingerprint: a Merkle tree over one batch's leaves (docs/PROOF.md §The combined fingerprint).
//
//   leaf  = SHA-256( document SHA-256 (32 bytes) ‖ salt (32 random bytes) )
//   node  = SHA-256( left (32 bytes) ‖ right (32 bytes) )
//
// Layout: the leaves are sorted by value (bytewise) and paired left to right, level by level; an odd one out at the
// end of a level is carried up unchanged. The root is the combined fingerprint; with one leaf the root is that leaf.
// A path lists, from the leaf up, each sibling and its side: ['R', s] means next = SHA-256(current ‖ s) (OpenTimestamps
// "append s, sha256"), ['L', s] means next = SHA-256(s ‖ current) ("prepend s, sha256").
import { compareBytes, concat, equalBytes, fromHex, sha256, toHex } from './bytes';

export type PathStep = ['L' | 'R', string];

export function leafHash(docSha256: Uint8Array, salt: Uint8Array): Promise<Uint8Array> {
  if (docSha256.length !== 32 || salt.length !== 32) throw new Error('leafHash: 32-byte fingerprint and salt expected');
  return sha256(concat(docSha256, salt));
}

/** Every level of the tree, leaves (sorted) first and the root last. */
export async function buildLevels(leaves: Uint8Array[]): Promise<Uint8Array[][]> {
  if (leaves.length === 0) throw new Error('buildLevels: no leaves');
  let level = [...leaves].sort(compareBytes);
  const levels: Uint8Array[][] = [level];
  while (level.length > 1) {
    const next: Uint8Array[] = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i]!;
      const right = level[i + 1];
      next.push(right ? await sha256(concat(left, right)) : left);
    }
    levels.push(next);
    level = next;
  }
  return levels;
}

export function rootOf(levels: Uint8Array[][]): Uint8Array {
  return levels[levels.length - 1]![0]!;
}

/** The path from the leaf at `index` (in the sorted leaves) to the root. */
export function pathFor(levels: Uint8Array[][], index: number): PathStep[] {
  const path: PathStep[] = [];
  let i = index;
  for (let d = 0; d < levels.length - 1; d++) {
    const level = levels[d]!;
    const isRight = i % 2 === 1;
    const sibling = isRight ? level[i - 1] : level[i + 1];
    if (sibling) path.push([isRight ? 'L' : 'R', toHex(sibling)]);
    i = Math.floor(i / 2);
  }
  return path;
}

/** Follows a path from a leaf; the result should be the batch's root. */
export async function rootFromPath(leaf: Uint8Array, path: PathStep[]): Promise<Uint8Array> {
  let cur = leaf;
  for (const [side, sib] of path) {
    const s = fromHex(sib);
    if (s.length !== 32 || (side !== 'L' && side !== 'R')) throw new Error('bad path step');
    cur = await sha256(side === 'R' ? concat(cur, s) : concat(s, cur));
  }
  return cur;
}

export async function pathReachesRoot(leaf: Uint8Array, path: PathStep[], root: Uint8Array): Promise<boolean> {
  try {
    return equalBytes(await rootFromPath(leaf, path), root);
  } catch {
    return false;
  }
}

export function isPath(v: unknown): v is PathStep[] {
  return Array.isArray(v) && v.length <= 64 && v.every((s) => Array.isArray(s) && s.length === 2 && (s[0] === 'L' || s[0] === 'R') && typeof s[1] === 'string' && /^[0-9a-f]{64}$/.test(s[1]));
}
