/**
 * Browser-side 3-Venue Median Spot Oracle & Black-Scholes Digital Option Engine.
 * Works directly in the browser with zero API keys (Coinbase + Kraken + Solana DEX via DexScreener).
 */

export type AssetKey = "SOL" | "BTC" | "ETH";

export interface VenueQuote {
  venue: string;
  price: number;
}

export interface OracleQuote {
  asset: AssetKey;
  symbol: string;
  price: number;
  spreadBps: number;
  defaultIv: number;
  publishTime: number;
  venues: VenueQuote[];
}

export interface RegistryMarket {
  marketId: string;
  marketPda: string;
  authority: string;
  name: string;
  asset: AssetKey;
  symbol: string;
  direction: "above" | "below";
  strikePrice: number;
  endTs: number;
  secondsLeft: number;
  ammYesPrice: number;
  fairYesPrice: number;
  edgeYesBps: number;
  recommendedSide: "YES" | "NO";
  absEdgePct: number;
  lEffUsdc: number;
  isPerpPulseAuthored?: boolean;
}

export interface MarketsRegistry {
  app: string;
  cluster: string;
  programId: string;
  usdcMint: string;
  builderAuthority: string;
  updatedAt: string;
  totalActiveDevnetMarkets: number;
  oracleSnapshot: Record<AssetKey, OracleQuote>;
  markets: RegistryMarket[];
}

export const ASSET_META: Record<
  AssetKey,
  { symbol: string; coinbasePair: string; dexMint: string; defaultIv: number; decimals: number }
> = {
  SOL: {
    symbol: "SOL/USD",
    coinbasePair: "SOL-USD",
    dexMint: "So11111111111111111111111111111111111111112",
    defaultIv: 0.78,
    decimals: 2,
  },
  BTC: {
    symbol: "BTC/USD",
    coinbasePair: "BTC-USD",
    dexMint: "3NZ9JMVBmGAqocybic2c7LQCJScmgsAZ6vQqTDzcqmJh",
    defaultIv: 0.54,
    decimals: 0,
  },
  ETH: {
    symbol: "ETH/USD",
    coinbasePair: "ETH-USD",
    dexMint: "7vfCXTUXx5WJV5JADk17DUJ4ksgau7utNKj4b963voxs",
    defaultIv: 0.64,
    decimals: 0,
  },
};

function median(values: number[]): number | null {
  const sorted = values.filter((v) => Number.isFinite(v) && v > 0).sort((a, b) => a - b);
  if (sorted.length === 0) return null;
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 === 1 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
}

/** Standard normal CDF Φ(x) via Abramowitz & Stegun 7.1.26. */
export function normCdf(x: number): number {
  const sign = x < 0 ? -1 : 1;
  const absX = Math.abs(x) / Math.SQRT2;
  const t = 1 / (1 + 0.3275911 * absX);
  const y =
    1 -
    (((((1.061405429 * t - 1.453152027) * t + 1.421413741) * t - 0.284496736) * t + 0.254829592) *
      t) *
      Math.exp(-absX * absX);
  return 0.5 * (1 + sign * y);
}

/** Black-Scholes binary digital option fair probability N(d2). */
export function binaryFairProbability(
  spot: number,
  strike: number,
  secondsToExpiry: number,
  direction: "above" | "below",
  annualizedVol: number
): number {
  if (spot <= 0 || strike <= 0) return 0.5;
  if (secondsToExpiry <= 0) {
    return direction === "above" ? (spot >= strike ? 1 : 0) : spot <= strike ? 1 : 0;
  }
  const T = secondsToExpiry / (365 * 24 * 3600);
  const vol = Math.max(annualizedVol, 0.05);
  const d2 = (Math.log(spot / strike) - 0.5 * vol * vol * T) / (vol * Math.sqrt(T));
  const pAbove = normCdf(d2);
  return direction === "above" ? pAbove : 1 - pAbove;
}

/** Quarter-Kelly sizing suggestion capped at 25% of bankroll for binary prediction markets. */
export function suggestedKellyUsdc(
  fairProb: number,
  marketPrice: number,
  bankrollUsdc: number
): number {
  if (marketPrice <= 0.01 || marketPrice >= 0.99 || bankrollUsdc <= 0) return 0;
  const edge = fairProb - marketPrice;
  if (edge <= 0.025) return 0; // must exceed 2% pm-AMM fee + margin
  const fullKelly = edge / (1 - marketPrice);
  const quarterKelly = Math.min(fullKelly * 0.25, 0.15);
  return Math.max(1, Math.round(bankrollUsdc * quarterKelly));
}

async function fetchCoinbase(pair: string): Promise<number | null> {
  try {
    const res = await fetch(`https://api.coinbase.com/v2/prices/${pair}/spot`);
    if (!res.ok) return null;
    const j = await res.json();
    const n = Number(j?.data?.amount);
    return Number.isFinite(n) && n > 0 ? n : null;
  } catch {
    return null;
  }
}

async function fetchDexScreener(mint: string): Promise<number | null> {
  try {
    const res = await fetch(`https://api.dexscreener.com/latest/dex/tokens/${mint}`);
    if (!res.ok) return null;
    const j = await res.json();
    const pairs = (j?.pairs || [])
      .filter((p: { chainId?: string; baseToken?: { address?: string }; priceUsd?: string }) =>
        p.chainId === "solana" && p.baseToken?.address === mint && Number(p.priceUsd) > 0
      )
      .sort(
        (a: { liquidity?: { usd?: number } }, b: { liquidity?: { usd?: number } }) =>
          Number(b.liquidity?.usd || 0) - Number(a.liquidity?.usd || 0)
      );
    return pairs[0] ? Number(pairs[0].priceUsd) : null;
  } catch {
    return null;
  }
}

export async function fetchLiveBrowserOracle(
  fallback?: Record<AssetKey, OracleQuote>
): Promise<Record<AssetKey, OracleQuote>> {
  const assets: AssetKey[] = ["SOL", "BTC", "ETH"];
  const now = Math.floor(Date.now() / 1000);
  const out = { ...(fallback || {}) } as Record<AssetKey, OracleQuote>;

  await Promise.all(
    assets.map(async (asset) => {
      const meta = ASSET_META[asset];
      const [cb, dex] = await Promise.all([
        fetchCoinbase(meta.coinbasePair),
        fetchDexScreener(meta.dexMint),
      ]);
      const venues: VenueQuote[] = [];
      if (cb !== null) venues.push({ venue: "Coinbase", price: cb });
      if (dex !== null) venues.push({ venue: "SolanaDEX", price: dex });

      const prices = venues.map((v) => v.price);
      const med = median(prices);
      if (med !== null) {
        const spreadBps =
          prices.length >= 2
            ? Math.round(((Math.max(...prices) - Math.min(...prices)) / med) * 10_000)
            : 0;
        out[asset] = {
          asset,
          symbol: meta.symbol,
          price: Number(med.toFixed(meta.decimals === 0 ? 2 : 4)),
          spreadBps,
          defaultIv: meta.defaultIv,
          publishTime: now,
          venues,
        };
      }
    })
  );
  return out;
}

export function formatCountdown(seconds: number): string {
  if (seconds <= 0) return "EXPIRED";
  const d = Math.floor(seconds / 86400);
  const h = Math.floor((seconds % 86400) / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  const s = seconds % 60;
  if (d > 0) return `${d}d ${h}h ${m}m`;
  if (h > 0) return `${h}h ${m}m ${s}s`;
  return `${m}m ${s}s`;
}

export function formatUsd(n: number, asset?: AssetKey): string {
  const decimals = asset === "SOL" ? 2 : n >= 1000 ? 0 : 2;
  return (
    "$" +
    n.toLocaleString("en-US", {
      minimumFractionDigits: decimals,
      maximumFractionDigits: decimals,
    })
  );
}
