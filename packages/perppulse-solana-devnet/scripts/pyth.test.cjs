const assert = require("node:assert/strict");
const test = require("node:test");
const {
  median,
  normCdf,
  binaryFairProbability,
  parsePriceMarketTitle,
  computeStrikePrice,
  evaluateOutcome,
  formatMarketName,
} = require("./oracle.cjs");

test("median handles 3 venues robustly against an outlier", () => {
  assert.equal(median([70.58, 70.61, 999.0]), 70.61);
  assert.equal(median([70.5, 70.6]), 70.55);
});

test("normCdf matches standard normal values accurately", () => {
  assert.ok(Math.abs(normCdf(0) - 0.5) < 1e-6);
  assert.ok(Math.abs(normCdf(1.96) - 0.975) < 0.001);
  assert.ok(Math.abs(normCdf(-1.96) - 0.025) < 0.001);
});

test("binaryFairProbability detects deep in-the-money below-strike edge", () => {
  // SOL at $70.59 vs SOL <= $75.00 in 5 days -> should be well above 50%
  const pBelow = binaryFairProbability(70.59, 75.0, 5 * 86400, "below", 0.78);
  assert.ok(pBelow > 0.65 && pBelow < 0.9, `expected 0.65..0.90, got ${pBelow}`);

  // At expiry, deterministic 1 or 0
  assert.equal(binaryFairProbability(70.59, 75.0, 0, "below", 0.78), 1);
  assert.equal(binaryFairProbability(70.59, 75.0, 0, "above", 0.78), 0);
});

test("parsePriceMarketTitle extracts asset, direction, and strike from live Devnet titles", () => {
  assert.deepEqual(parsePriceMarketTitle("SOL<=75.00 by 2026-12-04 08:00Z"), {
    asset: "SOL",
    direction: "below",
    strikePrice: 75,
  });
  assert.deepEqual(parsePriceMarketTitle("BTC>=77600.00 by 2026-12-04 08:00Z"), {
    asset: "BTC",
    direction: "above",
    strikePrice: 77600,
  });
  assert.deepEqual(parsePriceMarketTitle("Will SOL close above $75 on Dec 5 2026?"), {
    asset: "SOL",
    direction: "above",
    strikePrice: 75,
  });
  assert.deepEqual(parsePriceMarketTitle("Will BTC close above $150k on Dec 31, 2026?"), {
    asset: "BTC",
    direction: "above",
    strikePrice: 150000,
  });
  assert.equal(parsePriceMarketTitle("Florian Wirtz->Liverpool?"), null);
});

test("computeStrikePrice and formatMarketName stay cleanly within pm-AMM limits", () => {
  assert.equal(computeStrikePrice(70.62, "SOL", 0), 70.5);
  const name = formatMarketName("BTC", 77600, 1795803600, "above");
  assert.ok(Buffer.byteLength(name, "utf8") <= 64);
  assert.match(name, /^BTC>=77,600 @ \d{2}:\d{2} UTC$/);
});

test("evaluateOutcome produces deterministic winner and SHA-256 proof hash", () => {
  const proof = evaluateOutcome(
    {
      symbol: "SOL/USD",
      price: 70.59,
      spreadBps: 4,
      publishTime: 1795800000,
      venues: [
        { venue: "Coinbase", price: 70.59 },
        { venue: "Kraken", price: 70.585 },
      ],
    },
    75.0,
    "below"
  );
  assert.equal(proof.winningSide, "yes");
  assert.equal(proof.proofHash.length, 64);
});
