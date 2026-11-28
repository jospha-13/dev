/**
 * PerpPulse Multi-Venue Median Oracle & Black-Scholes Binary Option Fair-Value Engine.
 *
 * Aggregates 3 free, no-key live venues:
 *   1. Coinbase Public Spot API (SOL-USD, BTC-USD, ETH-USD)
 *   2. Kraken Public Ticker API (SOLUSD, XBTUSD, ETHUSD)
 *   3. Solana On-Chain DEX via DexScreener (wSOL / cbBTC / wETH liquidity-weighted spot)
 *
 * Also computes Black-Scholes digital option fair probability N(d2) and parses
 * on-chain pm-AMM market titles (e.g. "SOL<=75.00 by 2026-12-04 08:00Z",
 * "Will SOL close above $75 on Dec 5 2026?") to detect live mispricing edges.
 */

const crypto = require("node:crypto");

const ASSETS = {
  SOL: {
    symbol: "SOL/USD",
    coinbasePair: "SOL-USD",
    krakenPair: "SOLUSD",
    dexMint: "So11111111111111111111111111111111111111112",
    defaultIv: 0.78, // 78% annualized implied vol
    roundStep: 0.5,
    decimals: 2,
  },
  BTC: {
    symbol: "BTC/USD",
    coinbasePair: "BTC-USD",
    krakenPair: "XBTUSD",
    dexMint: "3NZ9JMVBmGAqocybic2c7LQCJScmgsAZ6vQqTDzcqmJh", // Portal wBTC on Solana
    defaultIv: 0.54,
    roundStep: 100,
    decimals: 0,
  },
  ETH: {
    symbol: "ETH/USD",
    coinbasePair: "ETH-USD",
    krakenPair: "ETHUSD",
    dexMint: "7vfCXTUXx5WJV5JADk17DUJ4ksgau7utNKj4b963voxs", // Portal wETH on Solana
    defaultIv: 0.64,
    roundStep: 10,
    decimals: 0,
  },
};

function median(values) {
  const sorted = values.filter((v) => Number.isFinite(v) && v > 0).sort((a, b) => a - b);
  if (sorted.length === 0) return null;
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 === 1 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
}

/** Standard normal CDF Φ(x) via Abramowitz & Stegun 7.1.26 (error < 1.5e-7). */
function normCdf(x) {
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

/**
 * Black-Scholes cash-or-nothing digital option probability:
 *   P(S_T >= K) = Φ(d2),  d2 = (ln(S/K) - 0.5 * σ² * T) / (σ * √T)
 *   P(S_T <= K) = 1 - Φ(d2)
 */
function binaryFairProbability(spot, strike, secondsToExpiry, direction, annualizedVol) {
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

/**
 * Parse strike & direction from real on-chain pm-AMM market names, e.g.:
 *   "SOL<=75.00 by 2026-12-04 08:00Z"
 *   "BTC>=77600.00 by 2026-12-04 08:00Z"
 *   "Will SOL close above $75 on Dec 5 2026?"
 *   "SOL > $70.50 @ 18:00 UTC"
 */
function parsePriceMarketTitle(title) {
  if (!title || typeof title !== "string") return null;
  const clean = title.trim();
  const assetMatch = clean.match(/\b(SOL|BTC|ETH)\b/i);
  if (!assetMatch) return null;
  const asset = assetMatch[1].toUpperCase();

  // Pattern 1: "SOL<=75.00" or "BTC >= $77,600" or "SOL > $70.50" or "BTC > $150k"
  const symMatch = clean.match(/\b(?:SOL|BTC|ETH)\s*(<=|>=|<|>)\s*\$?([\d,]+(?:\.\d+)?)(k)?\b/i);
  if (symMatch) {
    const op = symMatch[1];
    const mult = symMatch[3] ? 1000 : 1;
    const strike = Number(symMatch[2].replace(/,/g, "")) * mult;
    if (Number.isFinite(strike) && strike > 0) {
      return {
        asset,
        direction: op.startsWith(">") ? "above" : "below",
        strikePrice: strike,
      };
    }
  }

  // Pattern 2: "Will SOL close above $75..." / "above $150k" / "trade below $100"
  const wordMatch = clean.match(
    /\b(above|over|exceed|below|under)\s+\$?([\d,]+(?:\.\d+)?)(k)?\b/i
  );
  if (wordMatch) {
    const dirWord = wordMatch[1].toLowerCase();
    const mult = wordMatch[3] ? 1000 : 1;
    const strike = Number(wordMatch[2].replace(/,/g, "")) * mult;
    if (Number.isFinite(strike) && strike > 0) {
      return {
        asset,
        direction: ["above", "over", "exceed"].includes(dirWord) ? "above" : "below",
        strikePrice: strike,
      };
    }
  }

  return null;
}

async function fetchCoinbasePrice(pair, fetchImpl) {
  const res = await fetchImpl(`https://api.coinbase.com/v2/prices/${pair}/spot`, {
    headers: { Accept: "application/json" },
  });
  if (!res.ok) return null;
  const j = await res.json();
  const val = Number(j?.data?.amount);
  return Number.isFinite(val) && val > 0 ? val : null;
}

async function fetchKrakenPrice(pair, fetchImpl) {
  const res = await fetchImpl(`https://api.kraken.com/0/public/Ticker?pair=${pair}`, {
    headers: { Accept: "application/json" },
  });
  if (!res.ok) return null;
  const j = await res.json();
  const firstKey = Object.keys(j?.result || {})[0];
  if (!firstKey) return null;
  const t = j.result[firstKey];
  const bid = Number(t?.b?.[0]);
  const ask = Number(t?.a?.[0]);
  const mid = Number.isFinite(bid) && Number.isFinite(ask) ? (bid + ask) / 2 : Number(t?.c?.[0]);
  return Number.isFinite(mid) && mid > 0 ? mid : null;
}

async function fetchDexScreenerSolanaPrice(mint, fetchImpl) {
  const res = await fetchImpl(`https://api.dexscreener.com/latest/dex/tokens/${mint}`, {
    headers: { Accept: "application/json" },
  });
  if (!res.ok) return null;
  const j = await res.json();
  const pairs = (j?.pairs || [])
    .filter((p) => p.chainId === "solana" && p.baseToken?.address === mint && Number(p.priceUsd) > 0)
    .sort((a, b) => Number(b.liquidity?.usd || 0) - Number(a.liquidity?.usd || 0));
  return pairs[0] ? Number(pairs[0].priceUsd) : null;
}

async function fetchOraclePrices(assetList = ["SOL", "BTC", "ETH"], fetchImpl = globalThis.fetch) {
  const out = {};
  const ts = Math.floor(Date.now() / 1000);

  await Promise.all(
    assetList.map(async (asset) => {
      const cfg = ASSETS[asset];
      if (!cfg) return;
      const [cb, kr, dex] = await Promise.all([
        fetchCoinbasePrice(cfg.coinbasePair, fetchImpl).catch(() => null),
        fetchKrakenPrice(cfg.krakenPair, fetchImpl).catch(() => null),
        fetchDexScreenerSolanaPrice(cfg.dexMint, fetchImpl).catch(() => null),
      ]);
      const venues = [];
      if (cb !== null) venues.push({ venue: "Coinbase", price: cb });
      if (kr !== null) venues.push({ venue: "Kraken", price: kr });
      if (dex !== null) venues.push({ venue: "SolanaDEX", price: dex });

      const prices = venues.map((v) => v.price);
      const med = median(prices);
      if (med === null) {
        throw new Error(`All oracle venues failed for ${asset}`);
      }
      const spreadBps =
        prices.length >= 2
          ? Math.round(((Math.max(...prices) - Math.min(...prices)) / med) * 10_000)
          : 0;

      out[asset] = {
        asset,
        symbol: cfg.symbol,
        price: Number(med.toFixed(cfg.decimals === 0 ? 2 : 4)),
        spreadBps,
        defaultIv: cfg.defaultIv,
        publishTime: ts,
        venues,
      };
    })
  );
  return out;
}

function computeStrikePrice(spotPrice, asset, offsetBps = 0) {
  const cfg = ASSETS[asset];
  if (!cfg) throw new Error(`Unsupported asset: ${asset}`);
  const adjusted = spotPrice * (1 + offsetBps / 10_000);
  const rounded = Math.round(adjusted / cfg.roundStep) * cfg.roundStep;
  return Number(rounded.toFixed(cfg.decimals));
}

function evaluateOutcome(oracleEntry, strikePrice, direction = "above") {
  if (!oracleEntry || typeof oracleEntry.price !== "number" || !Number.isFinite(oracleEntry.price)) {
    throw new Error("Invalid oracle entry");
  }
  const winningSide =
    direction === "above"
      ? oracleEntry.price >= strikePrice
        ? "yes"
        : "no"
      : oracleEntry.price <= strikePrice
        ? "yes"
        : "no";

  const canonical = JSON.stringify({
    symbol: oracleEntry.symbol,
    strikePrice,
    direction,
    settlementPrice: oracleEntry.price,
    publishTime: oracleEntry.publishTime,
    venues: oracleEntry.venues,
    winningSide,
  });
  const proofHash = crypto.createHash("sha256").update(canonical).digest("hex");

  return {
    winningSide,
    settlementPrice: oracleEntry.price,
    spreadBps: oracleEntry.spreadBps,
    strikePrice,
    direction,
    publishTime: oracleEntry.publishTime,
    venues: oracleEntry.venues,
    proofHash,
    rule: `3-Venue Median ${oracleEntry.symbol} ${direction === "above" ? ">=" : "<="} $${strikePrice} -> YES else NO`,
  };
}

function formatMarketName(asset, strikePrice, endTs, direction = "above") {
  const cfg = ASSETS[asset];
  const strikeStr =
    cfg.decimals === 0 ? strikePrice.toLocaleString("en-US") : strikePrice.toFixed(cfg.decimals);
  const dt = new Date(endTs * 1000);
  const hh = String(dt.getUTCHours()).padStart(2, "0");
  const mm = String(dt.getUTCMinutes()).padStart(2, "0");
  const op = direction === "above" ? ">=" : "<=";
  return `${asset}${op}${strikeStr} @ ${hh}:${mm} UTC`.slice(0, 64);
}

module.exports = {
  ASSETS,
  median,
  normCdf,
  binaryFairProbability,
  parsePriceMarketTitle,
  fetchOraclePrices,
  computeStrikePrice,
  evaluateOutcome,
  formatMarketName,
};
