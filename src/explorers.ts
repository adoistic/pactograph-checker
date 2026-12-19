// Confirming a Bitcoin block with public block explorers (the Esplora API that blockstream.info and mempool.space both
// serve). The block at the attested height must have the attested merkle root.
export type ExplorerAnswer = { name: string; ok: boolean; answered: boolean; url: string | null; time: number | null };

export const EXPLORERS = [
  { name: 'blockstream.info', api: 'https://blockstream.info/api', page: 'https://blockstream.info/block/' },
  { name: 'mempool.space', api: 'https://mempool.space/api', page: 'https://mempool.space/block/' },
] as const;

export type Fetch = (input: string, init?: RequestInit) => Promise<Response>;

export async function blockInfo(height: number, api: string, f: Fetch = fetch): Promise<{ hash: string; time: number; merkleRoot: string }> {
  const h = await f(`${api}/block-height/${height}`, { signal: AbortSignal.timeout(15000) });
  const hash = (await h.text()).trim();
  if (!h.ok || !/^[0-9a-f]{64}$/.test(hash)) throw new Error(`${api}: no block at height ${height}`);
  const b = await f(`${api}/block/${hash}`, { signal: AbortSignal.timeout(15000) });
  const j = (await b.json()) as { timestamp?: number; merkle_root?: string; height?: number };
  if (typeof j.timestamp !== 'number' || typeof j.merkle_root !== 'string' || j.height !== height) throw new Error(`${api}: bad block`);
  return { hash, time: j.timestamp * 1000, merkleRoot: j.merkle_root };
}

/** Asks each explorer whether the block at `height` has `merkleRoot` (hex, as explorers show it). */
export function confirmWithExplorers(height: number, merkleRoot: string, f: Fetch = fetch): Promise<ExplorerAnswer[]> {
  return Promise.all(
    EXPLORERS.map(async (e) => {
      try {
        const info = await blockInfo(height, e.api, f);
        return { name: e.name, ok: info.merkleRoot === merkleRoot, answered: true, url: `${e.page}${info.hash}`, time: info.time };
      } catch {
        return { name: e.name, ok: false, answered: false, url: null, time: null };
      }
    }),
  );
}
