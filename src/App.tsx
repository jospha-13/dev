import React, { useCallback, useEffect, useMemo, useState } from "react";
import { PublicKey } from "@solana/web3.js";
import { getAssociatedTokenAddressSync } from "@solana/spl-token";
import type { MarketAccount, SwapDirection } from "@pm-amm/sdk";
import { useBurnerWallet } from "./lib/useBurnerWallet";
import { DEVNET } from "./lib/burner";
import { fetchMarkets, marketState, minOutput, quoteSwap } from "./lib/pm-amm-helpers";
import {
  ASSET_META,
  binaryFairProbability,
  fetchLiveBrowserOracle,
  formatCountdown,
  formatUsd,
  suggestedKellyUsdc,
  type AssetKey,
  type MarketsRegistry,
  type OracleQuote,
  type RegistryMarket,
} from "./lib/oracle";
import { CurveChart } from "./components/CurveChart";

interface TradeRecord {
  ts: number;
  marketName: string;
  direction: SwapDirection;
  amountUi: string;
  outUi: string;
  signature: string;
}

export default function App() {
  const burner = useBurnerWallet({ storageKey: "perppulse-devnet-burner-v1" });

  const [tab, setTab] = useState<"terminal" | "architecture">("terminal");
  const [registry, setRegistry] = useState<MarketsRegistry | null>(null);
  const [oracle, setOracle] = useState<Record<AssetKey, OracleQuote> | null>(null);
  const [onchainMap, setOnchainMap] = useState<Record<string, MarketAccount>>({});
  const [assetFilter, setAssetFilter] = useState<"ALL" | AssetKey>("ALL");
  const [selectedPda, setSelectedPda] = useState<string>("");
  const [nowSecs, setNowSecs] = useState(() => Math.floor(Date.now() / 1000));

  // Volatility override slider per asset (default from ASSET_META)
  const [volOverride, setVolOverride] = useState<Record<AssetKey, number>>({
    SOL: 0.78,
    BTC: 0.54,
    ETH: 0.64,
  });

  // Trade ticket state
  const [tradeMode, setTradeMode] = useState<"buy" | "sell">("buy");
  const [outcomeSide, setOutcomeSide] = useState<"yes" | "no">("yes");
  const [amountStr, setAmountStr] = useState("10");
  const [executing, setExecuting] = useState(false);
  const [txNotice, setTxNotice] = useState<{ kind: "ok" | "err" | "info"; text: string; sig?: string } | null>(
    null
  );
  const [positions, setPositions] = useState<{ yes: number; no: number }>({ yes: 0, no: 0 });
  const [trades, setTrades] = useState<TradeRecord[]>([]);
  const [copiedAddr, setCopiedAddr] = useState(false);

  // 1-second countdown tick
  useEffect(() => {
    const id = window.setInterval(() => setNowSecs(Math.floor(Date.now() / 1000)), 1000);
    return () => window.clearInterval(id);
  }, []);

  // Load synced Devnet market registry (works on root or /dev/ GitHub Pages subpath)
  useEffect(() => {
    fetch(`${import.meta.env.BASE_URL}markets-registry.json`)
      .then((r) => r.json())
      .then((data: MarketsRegistry) => {
        setRegistry(data);
        setOracle(data.oracleSnapshot);
        if (data.markets.length > 0) {
          setSelectedPda((prev) => prev || data.markets[0].marketPda);
        }
      })
      .catch((err) => console.error("Failed to load markets-registry.json", err));
  }, []);

  // Poll live multi-venue oracle every 20s when tab is visible
  useEffect(() => {
    if (!registry) return;
    let active = true;
    const poll = () => {
      if (document.hidden) return;
      fetchLiveBrowserOracle(registry.oracleSnapshot).then((fresh) => {
        if (active) setOracle(fresh);
      });
    };
    poll();
    const id = window.setInterval(poll, 20_000);
    return () => {
      active = false;
      window.clearInterval(id);
    };
  }, [registry]);

  // Batch-read live on-chain pm-AMM market accounts in ONE RPC call
  const refreshOnchainMarkets = useCallback(async () => {
    if (!burner.client || !registry || registry.markets.length === 0) return;
    try {
      const pdas = registry.markets.map((m) => new PublicKey(m.marketPda));
      const accounts = await fetchMarkets(burner.client, pdas);
      const next: Record<string, MarketAccount> = {};
      accounts.forEach((acc, i) => {
        if (acc) next[registry.markets[i].marketPda] = acc;
      });
      setOnchainMap(next);
    } catch (err) {
      console.warn("Batched devnet read warning:", err);
    }
  }, [burner.client, registry]);

  useEffect(() => {
    refreshOnchainMarkets();
    const id = window.setInterval(() => {
      if (!document.hidden) refreshOnchainMarkets();
    }, 20_000);
    return () => window.clearInterval(id);
  }, [refreshOnchainMarkets]);

  // Read user's YES and NO balances for the selected market
  const refreshSelectedPosition = useCallback(async () => {
    if (!burner.client || !burner.publicKey || !selectedPda) return;
    try {
      const mPk = new PublicKey(selectedPda);
      const yesAta = getAssociatedTokenAddressSync(burner.client.yesMint(mPk), burner.publicKey);
      const noAta = getAssociatedTokenAddressSync(burner.client.noMint(mPk), burner.publicKey);
      const res = await burner.connection.getMultipleParsedAccounts([yesAta, noAta]);
      const parseBal = (idx: number) => {
        const info = res.value[idx]?.data;
        if (info && "parsed" in info) {
          return Number(info.parsed?.info?.tokenAmount?.uiAmount ?? 0);
        }
        return 0;
      };
      setPositions({ yes: parseBal(0), no: parseBal(1) });
    } catch {
      setPositions({ yes: 0, no: 0 });
    }
  }, [burner.client, burner.connection, burner.publicKey, selectedPda]);

  useEffect(() => {
    refreshSelectedPosition();
  }, [refreshSelectedPosition]);

  // Enrich every market with live on-chain pm-AMM price & live Black-Scholes N(d2) edge
  const enrichedMarkets = useMemo(() => {
    if (!registry) return [];
    return registry.markets.map((m) => {
      const acc = onchainMap[m.marketPda];
      const st = acc ? marketState(acc, nowSecs) : null;
      const ammYes = st ? st.price : m.ammYesPrice;
      const secsLeft = st ? st.secondsLeft : Math.max(m.endTs - nowSecs, 0);
      const lEffUsdc = st ? st.lEff / 1_000_000 : m.lEffUsdc;
      const spot = oracle?.[m.asset]?.price ?? registry.oracleSnapshot[m.asset]?.price ?? 0;
      const iv = volOverride[m.asset] ?? ASSET_META[m.asset].defaultIv;
      const fairYes = binaryFairProbability(spot, m.strikePrice, secsLeft, m.direction, iv);
      const edgeYes = fairYes - ammYes;
      return {
        ...m,
        account: acc || null,
        state: st,
        ammYesPrice: ammYes,
        fairYesPrice: fairYes,
        edgeYes,
        absEdgePct: Math.abs(edgeYes) * 100,
        recommendedSide: (edgeYes >= 0 ? "YES" : "NO") as "YES" | "NO",
        secondsLeft: secsLeft,
        lEffUsdc,
        spotPrice: spot,
        iv,
      };
    });
  }, [registry, onchainMap, nowSecs, oracle, volOverride]);

  const filteredMarkets = useMemo(() => {
    if (assetFilter === "ALL") return enrichedMarkets;
    return enrichedMarkets.filter((m) => m.asset === assetFilter);
  }, [enrichedMarkets, assetFilter]);

  const selected = useMemo(
    () => enrichedMarkets.find((m) => m.marketPda === selectedPda) || enrichedMarkets[0] || null,
    [enrichedMarkets, selectedPda]
  );

  // Swap direction & live exact pm-AMM quote (with 2% fee & rescaled L_eff)
  const swapDirection: SwapDirection =
    tradeMode === "buy"
      ? outcomeSide === "yes"
        ? "usdcToYes"
        : "usdcToNo"
      : outcomeSide === "yes"
        ? "yesToUsdc"
        : "noToUsdc";

  const amountNum = Number(amountStr) || 0;
  const liveQuote = useMemo(() => {
    if (!selected?.account || amountNum <= 0) return null;
    try {
      const rawIn = Math.round(amountNum * 1_000_000);
      const q = quoteSwap(selected.account, swapDirection, rawIn, nowSecs);
      return {
        ...q,
        outUi: q.out / 1_000_000,
        feeUi: q.fee / 1_000_000,
        minOutRaw: minOutput(q, 100),
        minOutUi: minOutput(q, 100) / 1_000_000,
      };
    } catch {
      return null;
    }
  }, [selected, swapDirection, amountNum, nowSecs]);

  const kellyUsdc = useMemo(() => {
    if (!selected) return 0;
    const bankroll = burner.balances?.usdc ?? 1000;
    const targetFair = outcomeSide === "yes" ? selected.fairYesPrice : 1 - selected.fairYesPrice;
    const targetAmm = outcomeSide === "yes" ? selected.ammYesPrice : 1 - selected.ammYesPrice;
    return suggestedKellyUsdc(targetFair, targetAmm, bankroll);
  }, [selected, outcomeSide, burner.balances]);

  const handleCopyAddress = () => {
    if (!burner.publicKey) return;
    navigator.clipboard.writeText(burner.publicKey.toBase58());
    setCopiedAddr(true);
    setTimeout(() => setCopiedAddr(false), 1800);
  };

  const handleExecuteSwap = async () => {
    if (!burner.client || !selected?.account || !liveQuote || amountNum <= 0) return;
    if ((burner.balances?.sol ?? 0) < 0.001) {
      setTxNotice({
        kind: "info",
        text: "Your devnet burner wallet has 1,000 mUSDC ready, and needs ~0.01 free devnet SOL for Solana tx fees. Click 'Get Free Devnet SOL' in the top bar (paste your copied burner address), then tap execute!",
      });
      return;
    }

    setExecuting(true);
    setTxNotice(null);
    try {
      const rawIn = Math.round(amountNum * 1_000_000);
      const marketPk = new PublicKey(selected.marketPda);
      const sig = await burner.client.send.swap(
        marketPk,
        swapDirection,
        rawIn,
        liveQuote.minOutRaw
      );
      const sigStr = typeof sig === "string" ? sig : String(sig);
      setTxNotice({
        kind: "ok",
        text: `Settled on Solana Devnet: ${amountNum} ${tradeMode === "buy" ? "mUSDC" : outcomeSide.toUpperCase()} -> ~${liveQuote.outUi.toFixed(2)} ${tradeMode === "buy" ? outcomeSide.toUpperCase() : "mUSDC"}`,
        sig: sigStr,
      });
      setTrades((prev) => [
        {
          ts: Date.now(),
          marketName: selected.name,
          direction: swapDirection,
          amountUi: `${amountNum} ${tradeMode === "buy" ? "mUSDC" : outcomeSide.toUpperCase()}`,
          outUi: `${liveQuote.outUi.toFixed(2)} ${tradeMode === "buy" ? outcomeSide.toUpperCase() : "mUSDC"}`,
          signature: sigStr,
        },
        ...prev,
      ]);
      await Promise.all([burner.refresh(), refreshOnchainMarkets(), refreshSelectedPosition()]);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setTxNotice({ kind: "err", text: `Swap reverted: ${msg}` });
    } finally {
      setExecuting(false);
    }
  };

  const shortAddr = burner.publicKey
    ? `${burner.publicKey.toBase58().slice(0, 4)}…${burner.publicKey.toBase58().slice(-4)}`
    : "Loading…";
  const needsSol = (burner.balances?.sol ?? 0) < 0.002;

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="brand-group">
          <div className="brand">
            <div className="brand-mark">PP</div>
            <div className="brand-text">
              <h1>PerpPulse</h1>
              <span>Solana pm-AMM × Black-Scholes Edge Terminal</span>
            </div>
          </div>

          <nav className="nav-tabs" aria-label="Primary navigation">
            <button
              id="nav-terminal"
              className={`nav-tab ${tab === "terminal" ? "active" : ""}`}
              onClick={() => setTab("terminal")}
            >
              Live Edge Terminal
            </button>
            <button
              id="nav-architecture"
              className={`nav-tab ${tab === "architecture" ? "active" : ""}`}
              onClick={() => setTab("architecture")}
            >
              Why pm-AMM &amp; Math
            </button>
          </nav>
        </div>

        <div className="ticker-strip" aria-label="Live 3-Venue Median Spot Oracle">
          {(["SOL", "BTC", "ETH"] as AssetKey[]).map((sym) => {
            const q = oracle?.[sym];
            return (
              <div className="ticker-item mono" key={sym}>
                <span className="ticker-sym">{sym}</span>
                <span className="ticker-price">{q ? formatUsd(q.price, sym) : "—"}</span>
                {q && <span className="ticker-spread">±{q.spreadBps}bp</span>}
              </div>
            );
          })}
        </div>

        <div className="wallet-bar">
          <div className="wallet-chip">
            <span className={`wallet-dot ${needsSol ? "warn" : ""}`} />
            <div className="wallet-balances mono">
              <span className="bal-usdc">
                {burner.balances ? `${burner.balances.usdc.toLocaleString("en-US", { maximumFractionDigits: 1 })} mUSDC` : "Funding…"}
              </span>
              <span className="bal-sol">
                {burner.balances ? `${burner.balances.sol.toFixed(3)} SOL` : ""}
              </span>
            </div>
          </div>

          <button id="btn-copy-wallet" className="btn-ghost mono" onClick={handleCopyAddress}>
            {copiedAddr ? "Copied!" : shortAddr}
          </button>

          {needsSol && (
            <a
              id="btn-sol-faucet"
              className="btn-amber"
              href="https://faucet.solana.com/"
              target="_blank"
              rel="noreferrer"
              title="Copy your burner address and claim free devnet SOL for transaction fees"
            >
              Get Free Devnet SOL
            </a>
          )}
        </div>
      </header>

      {tab === "architecture" ? (
        <main className="arch-container">
          <div className="hero-card">
            <h2 style={{ fontFamily: "var(--font-display)", fontSize: 22 }}>
              Why PerpPulse Builds Directly on Paradigm&apos;s Solana pm-AMM
            </h2>
            <p style={{ color: "var(--text-secondary)", maxWidth: 820 }}>
              Short-horizon crypto perp binary markets (e.g., <em>SOL &lt;= $79 by Friday 08:00 UTC</em>)
              are mathematically identical to cash-or-nothing digital options. Traditional order books sit empty
              on long-tail strikes, while standard Uniswap CPMMs suffer unbounded Loss-Versus-Rebalancing (LVR)
              as outcome tokens converge to $0 or $1 at expiry.
            </p>
          </div>

          <div className="arch-grid">
            <section className="arch-card">
              <h3>1. Native Gaussian Invariant Alignment</h3>
              <p>
                Paradigm&apos;s <span className="code-pill">pm-AMM</span> derives its curve directly from
                Black-Scholes digital option dynamics: effective liquidity decays as{" "}
                <span className="code-pill">L_eff = L_0 · √(T − t)</span> and implied YES price equals{" "}
                <span className="code-pill">Φ((y − x) / L_eff)</span>.
              </p>
              <p>
                PerpPulse pairs that exact on-chain curve with live Black-Scholes fair probability{" "}
                <span className="code-pill">N(d2)</span> driven by real-time spot prices and implied volatility,
                surfacing arbitrage mispricings in basis points and keeping pm-AMM pools calibrated.
              </p>
            </section>

            <section className="arch-card">
              <h3>2. Multi-Venue Median Oracle + Verifiable Resolution</h3>
              <ul>
                <li>
                  Aggregates live spot quotes from <strong>Coinbase</strong>, <strong>Kraken</strong>, and{" "}
                  <strong>Solana On-Chain DEXs (DexScreener)</strong> to eliminate single-exchange wick manipulation.
                </li>
                <li>
                  Includes <span className="code-pill">scripts/perppulse-resolver.cjs</span> to seed rolling
                  SOL/BTC/ETH markets and auto-resolve expired markets with deterministic SHA-256 settlement proofs.
                </li>
                <li>
                  Transparent authority model: every market displays its on-chain authority PDA, expiry timestamp,
                  and live distance-to-strike.
                </li>
              </ul>
            </section>

            <section className="arch-card">
              <h3>3. Real On-Chain Solana Devnet Integration</h3>
              <ul>
                <li>
                  Program ID: <span className="code-pill">{DEVNET.programId.toBase58()}</span>
                </li>
                <li>
                  Collateral Mint (mUSDC): <span className="code-pill">{DEVNET.usdcMint.toBase58()}</span>
                </li>
                <li>
                  Uses batched <span className="code-pill">fetchMarkets()</span> (1 RPC call), exact accrued-reserve{" "}
                  <span className="code-pill">quoteSwap()</span> with 2% USDC-leg fee &amp; 1% slippage guard, and
                  1-tap auto-funded Devnet burner wallets.
                </li>
              </ul>
            </section>

            <section className="arch-card">
              <h3>4. Why pm-AMM Beats Alternatives for Perp Event Markets</h3>
              <ul>
                <li>
                  <strong>vs. CLOB Order Books:</strong> Instant continuous liquidity from t=0 across dozens of
                  strikes without hiring dedicated market makers.
                </li>
                <li>
                  <strong>vs. Constant-Product AMM (xy=k):</strong> Prevents LPs from being drained to 0 near expiry
                  by shrinking effective liquidity proportionally to √(T−t).
                </li>
                <li>
                  <strong>vs. Parimutuel Pools:</strong> Traders get deterministic upfront entry/exit pricing and can
                  take profit early via <span className="code-pill">yesToUsdc</span> /{" "}
                  <span className="code-pill">noToUsdc</span> before expiry.
                </li>
              </ul>
            </section>
          </div>
        </main>
      ) : (
        <main className="terminal-layout">
          {/* LEFT RAIL: Live On-Chain Devnet Market Edge Scanner */}
          <aside className="panel">
            <div className="panel-header">
              <div>
                <div className="panel-title">Live Devnet Edge Scanner</div>
                <div className="panel-sub">
                  {registry
                    ? `${filteredMarkets.length} price markets (${registry.totalActiveDevnetMarkets} active on-chain)`
                    : "Loading Solana Devnet markets…"}
                </div>
              </div>
              <button className="btn-ghost" onClick={refreshOnchainMarkets}>
                Sync
              </button>
            </div>

            <div className="filter-row">
              {(["ALL", "SOL", "BTC", "ETH"] as const).map((f) => (
                <button
                  key={f}
                  className={`filter-btn ${assetFilter === f ? "active" : ""}`}
                  onClick={() => setAssetFilter(f)}
                >
                  {f}
                </button>
              ))}
            </div>

            <div className="market-list">
              {filteredMarkets.map((m) => {
                const isSelected = selected?.marketPda === m.marketPda;
                const recYes = m.recommendedSide === "YES";
                return (
                  <button
                    key={m.marketPda}
                    className={`market-row ${isSelected ? "selected" : ""}`}
                    onClick={() => {
                      setSelectedPda(m.marketPda);
                      setOutcomeSide(recYes ? "yes" : "no");
                      setTradeMode("buy");
                      setTxNotice(null);
                    }}
                  >
                    <div className="market-row-top">
                      <span className="market-row-name">{m.name}</span>
                      <span className={`edge-tag ${recYes ? "yes" : "no"}`}>
                        {recYes ? "+" : "−"}
                        {m.absEdgePct.toFixed(1)}% {m.recommendedSide}
                      </span>
                    </div>
                    <div className="market-row-meta mono">
                      <span>
                        AMM {(m.ammYesPrice * 100).toFixed(1)}% · BS {(m.fairYesPrice * 100).toFixed(1)}%
                      </span>
                      <span>
                        L={m.lEffUsdc.toFixed(0)} · {formatCountdown(m.secondsLeft)}
                      </span>
                    </div>
                  </button>
                );
              })}
            </div>
          </aside>

          {/* CENTER: Market Deep Dive + Gaussian Curve + Activity */}
          <section className="center-col">
            {selected ? (
              <>
                <div className="hero-card">
                  <div className="market-head">
                    <div>
                      <h2>{selected.name}</h2>
                      <div className="panel-sub mono" style={{ marginTop: 4 }}>
                        PDA {selected.marketPda.slice(0, 8)}…{selected.marketPda.slice(-6)} · Expires in{" "}
                        {formatCountdown(selected.secondsLeft)}
                      </div>
                    </div>
                    <div className="market-links">
                      <a
                        className="btn-ghost"
                        href={`https://pm-amm-devnet.vercel.app/market/${selected.marketId}`}
                        target="_blank"
                        rel="noreferrer"
                      >
                        Open on pm-AMM ↗
                      </a>
                      <a
                        className="btn-ghost"
                        href={`https://solscan.io/account/${selected.marketPda}?cluster=devnet`}
                        target="_blank"
                        rel="noreferrer"
                      >
                        Solscan Devnet ↗
                      </a>
                    </div>
                  </div>

                  <div className="kpi-strip">
                    <div className="kpi-box">
                      <div className="kpi-label">On-Chain pm-AMM YES</div>
                      <div className="kpi-value">{(selected.ammYesPrice * 100).toFixed(2)}%</div>
                      <div className="kpi-sub mono">NO {((1 - selected.ammYesPrice) * 100).toFixed(2)}%</div>
                    </div>

                    <div className="kpi-box">
                      <div className="kpi-label">Black-Scholes Fair N(d2)</div>
                      <div className="kpi-value amber">{(selected.fairYesPrice * 100).toFixed(2)}%</div>
                      <div className="kpi-sub mono">IV σ = {Math.round(selected.iv * 100)}%</div>
                    </div>

                    <div className="kpi-box">
                      <div className="kpi-label">Detected Edge</div>
                      <div className={`kpi-value ${selected.recommendedSide === "YES" ? "yes" : "no"}`}>
                        {selected.edgeYes >= 0 ? "+" : ""}
                        {(selected.edgeYes * 100).toFixed(1)}%
                      </div>
                      <div className="kpi-sub">Signal: Buy {selected.recommendedSide}</div>
                    </div>

                    <div className="kpi-box">
                      <div className="kpi-label">{selected.symbol} Spot vs Strike</div>
                      <div className="kpi-value">{formatUsd(selected.spotPrice, selected.asset)}</div>
                      <div className="kpi-sub mono">
                        Strike {selected.direction === "above" ? "≥" : "≤"}{" "}
                        {formatUsd(selected.strikePrice, selected.asset)}
                      </div>
                    </div>
                  </div>

                  <div className="chart-section">
                    <div className="chart-header">
                      <div>
                        <div className="panel-title">Paradigm pm-AMM Gaussian Curve vs. Fair Value</div>
                        <div className="panel-sub">
                          Adjust implied volatility (σ) to stress-test the Black-Scholes binary option edge
                        </div>
                      </div>
                      <label className="vol-control mono">
                        <span>{selected.asset} IV: {Math.round(selected.iv * 100)}%</span>
                        <input
                          id="iv-slider"
                          type="range"
                          min={20}
                          max={150}
                          step={2}
                          value={Math.round(selected.iv * 100)}
                          onChange={(e) =>
                            setVolOverride((prev) => ({
                              ...prev,
                              [selected.asset]: Number(e.target.value) / 100,
                            }))
                          }
                        />
                      </label>
                    </div>

                    <CurveChart
                      ammYesPrice={selected.ammYesPrice}
                      fairYesPrice={selected.fairYesPrice}
                      asset={selected.asset}
                      strikePrice={selected.strikePrice}
                      spotPrice={selected.spotPrice}
                      direction={selected.direction}
                    />

                    <div className="telemetry-row">
                      <div className="telemetry-item">
                        <span>Effective Liquidity (L_eff)</span>
                        <strong>{selected.lEffUsdc.toFixed(2)} mUSDC</strong>
                      </div>
                      <div className="telemetry-item">
                        <span>Your Position (This Market)</span>
                        <strong>
                          {positions.yes.toFixed(2)} YES · {positions.no.toFixed(2)} NO
                        </strong>
                      </div>
                      <div className="telemetry-item">
                        <span>Quarter-Kelly Optimal Size</span>
                        <strong>{kellyUsdc > 0 ? `${kellyUsdc} mUSDC` : "No edge > 2% fee"}</strong>
                      </div>
                    </div>
                  </div>
                </div>

                {/* Live Execution History */}
                <div className="panel">
                  <div className="panel-header">
                    <div>
                      <div className="panel-title">On-Chain Devnet Execution Ledger</div>
                      <div className="panel-sub">Every swap settles directly against Solana pm-AMM program</div>
                    </div>
                  </div>
                  {trades.length === 0 ? (
                    <div style={{ padding: "18px 16px", color: "var(--text-muted)", fontSize: 13 }}>
                      No trades executed in this browser session yet. Pick an edge from the scanner and click{" "}
                      <strong>Execute 1-Tap Swap</strong> on the right to settle a live Solana Devnet transaction.
                    </div>
                  ) : (
                    <table className="ledger-table mono">
                      <thead>
                        <tr>
                          <th>Market</th>
                          <th>Direction</th>
                          <th>In → Out</th>
                          <th>Solscan Proof</th>
                        </tr>
                      </thead>
                      <tbody>
                        {trades.map((t) => (
                          <tr key={t.signature}>
                            <td>{t.marketName}</td>
                            <td>{t.direction}</td>
                            <td>
                              {t.amountUi} → {t.outUi}
                            </td>
                            <td>
                              <a
                                href={`https://solscan.io/tx/${t.signature}?cluster=devnet`}
                                target="_blank"
                                rel="noreferrer"
                              >
                                {t.signature.slice(0, 10)}… ↗
                              </a>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  )}
                </div>
              </>
            ) : (
              <div className="hero-card">Loading live Solana Devnet markets…</div>
            )}
          </section>

          {/* RIGHT RAIL: 1-Tap Execution Ticket */}
          <aside className="panel ticket-col">
            <div className="panel-header">
              <div>
                <div className="panel-title">1-Tap pm-AMM Order Ticket</div>
                <div className="panel-sub">Exact accrued quote · 2% fee · 1% slippage guard</div>
              </div>
            </div>

            <div className="ticket-body">
              <div className="mode-toggle">
                <button
                  className={`mode-btn ${tradeMode === "buy" ? "active" : ""}`}
                  onClick={() => setTradeMode("buy")}
                >
                  Buy Outcome
                </button>
                <button
                  className={`mode-btn ${tradeMode === "sell" ? "active" : ""}`}
                  onClick={() => setTradeMode("sell")}
                >
                  Sell Position
                </button>
              </div>

              <div className="side-tabs">
                <button
                  id="btn-side-yes"
                  className={`side-btn ${outcomeSide === "yes" ? "active-yes" : ""}`}
                  onClick={() => setOutcomeSide("yes")}
                >
                  YES · {selected ? `${(selected.ammYesPrice * 100).toFixed(1)}¢` : "—"}
                </button>
                <button
                  id="btn-side-no"
                  className={`side-btn ${outcomeSide === "no" ? "active-no" : ""}`}
                  onClick={() => setOutcomeSide("no")}
                >
                  NO · {selected ? `${((1 - selected.ammYesPrice) * 100).toFixed(1)}¢` : "—"}
                </button>
              </div>

              <div className="input-group">
                <label>
                  <span>{tradeMode === "buy" ? "Amount (mUSDC)" : `Amount (${outcomeSide.toUpperCase()} tokens)`}</span>
                  <span className="mono">
                    Avail:{" "}
                    {tradeMode === "buy"
                      ? `${(burner.balances?.usdc ?? 0).toFixed(1)} mUSDC`
                      : `${(outcomeSide === "yes" ? positions.yes : positions.no).toFixed(2)}`}
                  </span>
                </label>
                <input
                  id="input-trade-amount"
                  className="amount-input"
                  type="number"
                  min="1"
                  step="1"
                  value={amountStr}
                  onChange={(e) => setAmountStr(e.target.value)}
                />
                <div className="quick-amounts">
                  <button className="quick-btn" onClick={() => setAmountStr("5")}>
                    $5
                  </button>
                  <button className="quick-btn" onClick={() => setAmountStr("10")}>
                    $10
                  </button>
                  <button className="quick-btn" onClick={() => setAmountStr("25")}>
                    $25
                  </button>
                  <button
                    className="quick-btn"
                    onClick={() => setAmountStr(String(kellyUsdc > 0 ? kellyUsdc : 15))}
                    title="Fill Quarter-Kelly optimal size"
                  >
                    Kelly
                  </button>
                </div>
              </div>

              <div className="quote-box">
                <div className="quote-row">
                  <span>Estimated Output</span>
                  <strong>
                    {liveQuote
                      ? `${liveQuote.outUi.toFixed(3)} ${tradeMode === "buy" ? outcomeSide.toUpperCase() : "mUSDC"}`
                      : "—"}
                  </strong>
                </div>
                <div className="quote-row">
                  <span>Min Output (1% slippage)</span>
                  <strong>{liveQuote ? liveQuote.minOutUi.toFixed(3) : "—"}</strong>
                </div>
                <div className="quote-row">
                  <span>pm-AMM Fee (2% USDC leg)</span>
                  <strong>{liveQuote ? `${liveQuote.feeUi.toFixed(3)} mUSDC` : "—"}</strong>
                </div>
                <div className="quote-row">
                  <span>Max Payout If Correct</span>
                  <strong style={{ color: "#34d399" }}>
                    {liveQuote && tradeMode === "buy"
                      ? `${liveQuote.outUi.toFixed(2)} mUSDC (+${(
                          ((liveQuote.outUi - amountNum) / Math.max(amountNum, 1)) *
                          100
                        ).toFixed(0)}%)`
                      : "—"}
                  </strong>
                </div>
              </div>

              <button
                id="btn-execute-swap"
                className={`execute-btn ${outcomeSide}`}
                disabled={executing || !liveQuote || !selected?.account}
                onClick={handleExecuteSwap}
              >
                {executing
                  ? "Confirming on Solana Devnet…"
                  : `Execute 1-Tap ${tradeMode === "buy" ? "Buy" : "Sell"} ${outcomeSide.toUpperCase()}`}
              </button>

              {txNotice && (
                <div className={`status-banner ${txNotice.kind}`}>
                  {txNotice.text}{" "}
                  {txNotice.sig && (
                    <a
                      href={`https://solscan.io/tx/${txNotice.sig}?cluster=devnet`}
                      target="_blank"
                      rel="noreferrer"
                    >
                      View on Solscan Devnet ↗
                    </a>
                  )}
                </div>
              )}

              <div className="panel-sub" style={{ lineHeight: 1.5 }}>
                Devnet-only burner wallet auto-funded with 1,000 mUSDC via{" "}
                <span className="mono">pm-amm-devnet.vercel.app</span>. Never sends or asks for mainnet keys.
              </div>
            </div>
          </aside>
        </main>
      )}
    </div>
  );
}
