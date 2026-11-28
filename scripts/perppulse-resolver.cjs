#!/usr/bin/env node
/**
 * PerpPulse Live Solana Devnet Scanner, Seeder & Multi-Venue Oracle Resolver.
 *
 * Modes:
 *   --sync     : Scans all live on-chain pm-AMM markets (443b), pairs crypto/perp
 *                price markets with live 3-venue median spot prices (Coinbase + Kraken
 *                + Solana DEX), computes Black-Scholes N(d2) fair values & mispricing edges,
 *                and writes public/markets-registry.json (requires 0 SOL!).
 *   --seed     : Creates new PerpPulse SOL/BTC/ETH markets on Solana Devnet (requires
 *                ~0.15 devnet SOL + 180 mUSDC in .devnet-builder-wallet.json).
 *   --resolve  : Resolves expired PerpPulse-authored markets on-chain with SHA-256 proofs.
 */

const fs = require("node:fs");
const path = require("node:path");
const { Connection, Keypair, PublicKey, LAMPORTS_PER_SOL } = require("@solana/web3.js");
const { AnchorProvider, Wallet } = require("@anchor-lang/core");
const { getAssociatedTokenAddressSync } = require("@solana/spl-token");
const { PmAmmClient } = require("@pm-amm/sdk");
const { i80f48ToNumber, priceFromReserves, estimateSwapOutput } = require("@pm-amm/sdk/math");
const {
  binaryFairProbability,
  parsePriceMarketTitle,
  fetchOraclePrices,
  computeStrikePrice,
  evaluateOutcome,
  formatMarketName,
} = require("./oracle.cjs");

const RPC = process.env.RPC_URL || "https://api.devnet.solana.com";
const FAUCET_APP = "https://pm-amm-devnet.vercel.app";
const PROGRAM_ID = new PublicKey("GV1FMGHRYBjQLaghE5fnGuYCuCcpdt3GD5xEX3TwN16y");
const USDC_MINT = new PublicKey("3WQ8hCqTNwjrh8WzE2XyoZoUrd1miPcwWfMkmFPUMEWZ");
const ROOT = path.resolve(__dirname, "..");
const WALLET_FILE = path.join(ROOT, ".devnet-builder-wallet.json");
const REGISTRY_FILE = path.join(ROOT, "public", "markets-registry.json");

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function loadBuilderWallet() {
  if (fs.existsSync(WALLET_FILE)) {
    return Keypair.fromSecretKey(Uint8Array.from(JSON.parse(fs.readFileSync(WALLET_FILE, "utf8"))));
  }
  const kp = Keypair.generate();
  fs.writeFileSync(WALLET_FILE, JSON.stringify(Array.from(kp.secretKey)), "utf8");
  return kp;
}

function saveRegistry(reg) {
  reg.updatedAt = new Date().toISOString();
  fs.mkdirSync(path.dirname(REGISTRY_FILE), { recursive: true });
  fs.writeFileSync(REGISTRY_FILE, JSON.stringify(reg, null, 2) + "\n", "utf8");
}

async function getUsdcBalance(conn, owner) {
  const ata = getAssociatedTokenAddressSync(USDC_MINT, owner);
  try {
    return Number((await conn.getTokenAccountBalance(ata)).value.uiAmount ?? 0);
  } catch {
    return 0;
  }
}

function computeLiveMarketState(m, now = Math.floor(Date.now() / 1000)) {
  const endTs = m.endTs.toNumber();
  const lZero = i80f48ToNumber(m.lZero);
  const lEff = lZero * Math.sqrt(Math.max(endTs - now, 1));
  const lLast = lZero * Math.sqrt(Math.max(endTs - m.lastAccrualTs.toNumber(), 1));
  const scale = lLast > 0 ? lEff / lLast : 0;
  const x = i80f48ToNumber(m.reserveYes) * scale;
  const y = i80f48ToNumber(m.reserveNo) * scale;
  return {
    x,
    y,
    lEff,
    lEffUsdc: Number((lEff / 1_000_000).toFixed(2)),
    price: priceFromReserves(x, y, lEff),
    endTs,
    secondsLeft: Math.max(endTs - now, 0),
  };
}

async function syncLiveDevnetMarkets(client, kp) {
  const [oracle, allMarkets] = await Promise.all([
    fetchOraclePrices(["SOL", "BTC", "ETH"]),
    client.fetchAllMarkets(443),
  ]);
  const now = Math.floor(Date.now() / 1000);
  const scored = [];

  for (const m of allMarkets) {
    const a = m.account;
    if (a.resolved) continue;
    const endTs = a.endTs.toNumber();
    if (endTs <= now) continue;

    const name = Buffer.from(a.name).toString("utf8").replace(/\0/g, "").trim();
    const parsed = parsePriceMarketTitle(name);
    if (!parsed) continue;

    const spotInfo = oracle[parsed.asset];
    if (!spotInfo) continue;

    const st = computeLiveMarketState(a, now);
    if (st.lEffUsdc < 10) continue; // skip dust test pools

    const fairYes = binaryFairProbability(
      spotInfo.price,
      parsed.strikePrice,
      st.secondsLeft,
      parsed.direction,
      spotInfo.defaultIv
    );
    const edgeYes = fairYes - st.price; // positive => BUY YES, negative => BUY NO
    const absEdgePct = Math.abs(edgeYes) * 100;

    scored.push({
      marketId: a.marketId.toString(),
      marketPda: m.publicKey.toBase58(),
      authority: a.authority.toBase58(),
      name,
      asset: parsed.asset,
      symbol: spotInfo.symbol,
      direction: parsed.direction,
      strikePrice: parsed.strikePrice,
      endTs,
      secondsLeft: st.secondsLeft,
      ammYesPrice: Number(st.price.toFixed(4)),
      fairYesPrice: Number(fairYes.toFixed(4)),
      edgeYesBps: Math.round(edgeYes * 10_000),
      recommendedSide: edgeYes >= 0 ? "YES" : "NO",
      absEdgePct: Number(absEdgePct.toFixed(2)),
      lEffUsdc: st.lEffUsdc,
      isPerpPulseAuthored: a.authority.toBase58() === kp.publicKey.toBase58(),
    });
  }

  // Sort by highest liquidity + edge quality so the best real markets lead
  scored.sort((a, b) => b.lEffUsdc * (1 + b.absEdgePct / 10) - a.lEffUsdc * (1 + a.absEdgePct / 10));

  const registry = {
    app: "PerpPulse",
    cluster: "devnet",
    programId: PROGRAM_ID.toBase58(),
    usdcMint: USDC_MINT.toBase58(),
    builderAuthority: kp.publicKey.toBase58(),
    totalActiveDevnetMarkets: allMarkets.filter((m) => !m.account.resolved && m.account.endTs.toNumber() > now).length,
    oracleSnapshot: oracle,
    markets: scored.slice(0, 18),
  };

  saveRegistry(registry);
  console.log(
    `[SYNC] Indexed ${registry.markets.length} live Solana Devnet price-action pm-AMM markets (out of ${registry.totalActiveDevnetMarkets} active total)`
  );
  for (const m of registry.markets.slice(0, 8)) {
    console.log(
      `  ${m.name.padEnd(38)} | AMM ${(m.ammYesPrice * 100).toFixed(1)}% vs BS ${(m.fairYesPrice * 100).toFixed(1)}% | Edge ${(m.edgeYesBps / 100).toFixed(1)}% (${m.recommendedSide}) | L_eff ${m.lEffUsdc}`
    );
  }
}

async function seedMarkets(conn, client, kp) {
  const sol = (await conn.getBalance(kp.publicKey)) / LAMPORTS_PER_SOL;
  const usdc = await getUsdcBalance(conn, kp.publicKey);
  if (sol < 0.08) {
    console.error(
      `[NEED SOL] Builder wallet ${kp.publicKey.toBase58()} has ${sol.toFixed(4)} SOL (and ${usdc} mUSDC). Fund >= 0.2 devnet SOL at https://faucet.solana.com then re-run npm run seed.`
    );
    process.exit(1);
  }

  const oracle = await fetchOraclePrices(["SOL", "BTC", "ETH"]);
  const specs = [
    { asset: "SOL", durationSecs: 24 * 3600, offsetBps: 0, depositUsdc: 50 },
    { asset: "BTC", durationSecs: 48 * 3600, offsetBps: 50, depositUsdc: 50 },
    { asset: "ETH", durationSecs: 72 * 3600, offsetBps: -25, depositUsdc: 50 },
  ];

  for (const spec of specs) {
    const spot = oracle[spec.asset];
    const strike = computeStrikePrice(spot.price, spec.asset, spec.offsetBps);
    const estEndTs = Math.floor(Date.now() / 1000) + spec.durationSecs;
    const name = formatMarketName(spec.asset, strike, estEndTs, "above");
    const created = await client.send.createMarket({
      name,
      durationSecs: spec.durationSecs,
      initialPriceBps: 5000,
      depositUsdc: spec.depositUsdc,
    });
    const marketPk = new PublicKey(created.marketPda);
    await sleep(1000);
    const onchain = await client.fetchMarket(marketPk);
    const st = computeLiveMarketState(onchain);
    const rawIn = 5_000_000;
    const { output } = estimateSwapOutput(st.x, st.y, st.lEff, rawIn * 0.98, "yes");
    await client.send.swap(marketPk, "usdcToYes", rawIn, Math.floor(output * 0.97));
    console.log(`[SEEDED] ${name} -> ${created.marketPda}`);
  }
  await syncLiveDevnetMarkets(client, kp);
}

async function resolveExpiredMarkets(client, kp) {
  const all = await client.fetchAllMarkets(443);
  const now = Math.floor(Date.now() / 1000);
  const mine = all.filter(
    (m) =>
      !m.account.resolved &&
      m.account.endTs.toNumber() <= now &&
      m.account.authority.toBase58() === kp.publicKey.toBase58()
  );
  if (mine.length === 0) {
    console.log("[RESOLVE] No expired PerpPulse-authored markets ready to resolve.");
    return;
  }
  const oracle = await fetchOraclePrices(["SOL", "BTC", "ETH"]);
  for (const m of mine) {
    const name = Buffer.from(m.account.name).toString("utf8").replace(/\0/g, "").trim();
    const parsed = parsePriceMarketTitle(name);
    if (!parsed) continue;
    const proof = evaluateOutcome(oracle[parsed.asset], parsed.strikePrice, parsed.direction);
    const tx = await client.send.resolveMarket(m.publicKey, proof.winningSide);
    console.log(`[RESOLVED] ${name} -> ${proof.winningSide.toUpperCase()} | sha256=${proof.proofHash.slice(0, 16)} | tx=${tx}`);
  }
}

async function main() {
  const args = new Set(process.argv.slice(2));
  const conn = new Connection(RPC, "confirmed");
  const kp = loadBuilderWallet();
  const provider = new AnchorProvider(conn, new Wallet(kp), { commitment: "confirmed" });
  const client = PmAmmClient.fromProvider(provider, PROGRAM_ID, USDC_MINT);

  if (args.has("--seed")) {
    await seedMarkets(conn, client, kp);
  } else if (args.has("--resolve")) {
    await resolveExpiredMarkets(client, kp);
  } else {
    await syncLiveDevnetMarkets(client, kp);
  }
}

main().catch((err) => {
  console.error("[FATAL]", err);
  process.exit(1);
});
