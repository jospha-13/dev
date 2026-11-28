/**
 * Live Pyth Hermes v2 Price Feed & Verifiable Settlement Proof Module.
 * Zero API key required. Uses canonical Pyth mainnet price feeds for deterministic
 * binary outcome resolution on Solana pm-AMM prediction markets.
 */

const PYTH_HERMES_BASE = "https://hermes.pyth.network/v2/updates/price/latest";

const PYTH_FEEDS = {
  SOL: {
    symbol: "SOL/USD",
    feedId: "0xef0d8b6fda2ceba41da15d4095d1da392a0d2f8ed0c6c7bc0f4cfac8c280b56d",
    roundStep: 0.5,
    decimals: 2,
  },
  BTC: {
    symbol: "BTC/USD",
    feedId: "0xe62df6c8b4a85fe1a67db44dc12de5db330f7ac66b72dc658afedf0f4a415b43",
    roundStep: 100,
    decimals: 0,
  },
  ETH: {
    symbol: "ETH/USD",
    feedId: "0xff61491a931112ddf1bd8147cd1b641375f79f5825126d665480874634fd0ace",
    roundStep: 10,
    decimals: 0,
  },
};

function parsePythPriceEntry(entry) {
  const p = entry.price;
  const expo = Number(p.expo);
  const scale = Math.pow(10, expo);
  const price = Number(p.price) * scale;
  const conf = Number(p.conf) * scale;
  return {
    id: `0x${String(entry.id).replace(/^0x/, "")}`,
    price,
    conf,
    expo,
    publishTime: Number(p.publish_time),
    rawPrice: String(p.price),
    rawConf: String(p.conf),
  };
}

async function fetchPythPrices(assets = ["SOL", "BTC", "ETH"], fetchImpl = globalThis.fetch) {
  const ids = assets.map((a) => PYTH_FEEDS[a].feedId);
  const query = ids.map((id) => `ids[]=${encodeURIComponent(id)}`).join("&");
  const url = `${PYTH_HERMES_BASE}?${query}&parsed=true`;
  const res = await fetchImpl(url, { headers: { Accept: "application/json" } });
  if (!res.ok) {
    throw new Error(`Pyth Hermes HTTP ${res.status}`);
  }
  const data = await res.json();
  const parsedList = Array.isArray(data.parsed) ? data.parsed : [];
  const byId = new Map();
  for (const item of parsedList) {
    const norm = parsePythPriceEntry(item);
    byId.set(norm.id.toLowerCase(), norm);
  }
  const result = {};
  for (const asset of assets) {
    const cfg = PYTH_FEEDS[asset];
    const found = byId.get(cfg.feedId.toLowerCase());
    if (!found) throw new Error(`Missing Pyth price for ${asset}`);
    result[asset] = {
      asset,
      symbol: cfg.symbol,
      ...found,
    };
  }
  return result;
}

/**
 * Compute a clean near-the-money strike price rounded to the asset's step
 * (with optional directional offset in basis points so markets start lively).
 */
function computeStrikePrice(spotPrice, asset, offsetBps = 0) {
  const cfg = PYTH_FEEDS[asset];
  if (!cfg) throw new Error(`Unsupported asset: ${asset}`);
  const adjusted = spotPrice * (1 + offsetBps / 10_000);
  const rounded = Math.round(adjusted / cfg.roundStep) * cfg.roundStep;
  return Number(rounded.toFixed(cfg.decimals));
}

/**
 * Deterministic binary settlement rule:
 * YES wins iff canonical Pyth price >= strikePrice; NO wins otherwise.
 */
function evaluateOutcome(pythEntry, strikePrice) {
  if (!pythEntry || typeof pythEntry.price !== "number" || !Number.isFinite(pythEntry.price)) {
    throw new Error("Invalid Pyth price entry for resolution");
  }
  const winningSide = pythEntry.price >= strikePrice ? "yes" : "no";
  return {
    winningSide,
    settlementPrice: pythEntry.price,
    confidence: pythEntry.conf,
    strikePrice,
    publishTime: pythEntry.publishTime,
    feedId: pythEntry.id,
    hermesVerifyUrl: `${PYTH_HERMES_BASE}?ids[]=${encodeURIComponent(pythEntry.id)}&parsed=true`,
    rule: `Pyth ${pythEntry.symbol || pythEntry.id} >= $${strikePrice} -> YES else NO`,
  };
}

function formatMarketName(asset, strikePrice, endTs) {
  const cfg = PYTH_FEEDS[asset];
  const strikeStr =
    cfg.decimals === 0 ? strikePrice.toLocaleString("en-US") : strikePrice.toFixed(cfg.decimals);
  const dt = new Date(endTs * 1000);
  const hh = String(dt.getUTCHours()).padStart(2, "0");
  const mm = String(dt.getUTCMinutes()).padStart(2, "0");
  // pm-AMM enforces 1..64 bytes for market name
  return `${asset} > $${strikeStr} @ ${hh}:${mm} UTC`.slice(0, 64);
}

module.exports = {
  PYTH_HERMES_BASE,
  PYTH_FEEDS,
  parsePythPriceEntry,
  fetchPythPrices,
  computeStrikePrice,
  evaluateOutcome,
  formatMarketName,
};
