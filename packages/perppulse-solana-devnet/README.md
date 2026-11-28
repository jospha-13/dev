# PerpPulse — Solana `pm-AMM` Binary Option Pricing & 1-Tap Execution Terminal

**Built for the Solana Foundation Hackathon: Perps & Prediction Markets (`hackathons.solana.com`) + Spark `$PREDICT` pm-AMM Sponsor Track.**

`PerpPulse` bridges **Solana perpetuals / spot price action** with **Paradigm's Gaussian `pm-AMM` prediction market engine** (`GV1FMGHRYBjQLaghE5fnGuYCuCcpdt3GD5xEX3TwN16y` on Solana Devnet).

---

## Why `pm-AMM` Is the Core Primitive

Short-horizon crypto price prediction markets (e.g., `SOL<=79.00 by 2026-12-04 08:00Z`, `BTC>=77600.00 by 2026-12-04 08:00Z`, `ETH<=1965.00 by 2026-12-04 08:00Z`) are mathematically cash-or-nothing digital options:

- **vs. Order Books (CLOB):** Long-tail expiry/strike pairs sit illiquid without active market makers. `pm-AMM` supplies continuous two-sided liquidity from `t=0`.
- **vs. Constant-Product AMM (`xy=k`):** Standard AMMs suffer unbounded Loss-Versus-Rebalancing (LVR) as binary tokens converge to `0` or `1` at expiry. Paradigm's `pm-AMM` decays effective liquidity as $L_{\text{eff}} = L_0 \sqrt{T - t}$ so LP loss remains uniform across time and price.
- **vs. Parimutuel Pools:** Traders receive exact upfront quotes (`quoteSwap`) and can exit early via `yesToUsdc` / `noToUsdc`.

Because Paradigm derived `pm-AMM` directly from Gaussian digital option dynamics ($P = \Phi((y - x) / L_{\text{eff}})$), **`PerpPulse` pairs the live on-chain `pm-AMM` curve with a real-time Black-Scholes digital option fair-value engine ($N(d_2)$)** fed by a **3-venue median spot oracle (Coinbase + Kraken + Solana On-Chain DEXs)**.

---

## Key Features Working End-to-End Today

1. **Live Solana Devnet Market Edge Scanner:** Reads active `pm-AMM` markets directly from Solana Devnet in a single batched `fetchMarkets()` RPC call, automatically parses strike & direction (`SOL`, `BTC`, `ETH`), and ranks live mispricing edges in basis points.
2. **Interactive Black-Scholes $N(d_2)$ vs. `pm-AMM` Gaussian Curve Visualizer:** Stress-test implied volatility ($\sigma$) live and compute Quarter-Kelly position sizing net of the 2% USDC-leg fee.
3. **1-Tap Auto-Funded Burner Wallet Execution:** Every visitor automatically receives an isolated Devnet burner wallet funded with **1,000 `mUSDC`** via the official `pm-AMM` faucet — trade `usdcToYes`, `usdcToNo`, `yesToUsdc`, `noToUsdc` with 1% slippage protection (`minOutput`) and instant Solscan Devnet TX links.
4. **Multi-Venue Median Oracle Seeder & Auto-Resolver (`scripts/perppulse-resolver.cjs`):**
   - `npm run sync`: Indexes live Devnet `pm-AMM` crypto markets + 3-venue median spot snapshot.
   - `npm run seed`: Seeds new rolling SOL/BTC/ETH markets on Devnet.
   - `npm run resolve`: Deterministically resolves expired markets using the 3-venue median price and outputs a verifiable SHA-256 settlement proof hash.

---

## Quick Start (Zero Mainnet Keys — Devnet Only)

```bash
npm install
npm test                    # 6/6 oracle & Black-Scholes unit tests
npm run sync                # Sync live Solana Devnet pm-AMM markets + live spot oracle
npm run dev                 # Launch local terminal on http://localhost:5173
npm run build               # Production bundle for Cloudflare Pages / Vercel
```

---

## Verified On-Chain Constants (Solana Devnet)

- **pm-AMM Program ID:** `GV1FMGHRYBjQLaghE5fnGuYCuCcpdt3GD5xEX3TwN16y`
- **Devnet Collateral (`mUSDC`, 6 decimals):** `3WQ8hCqTNwjrh8WzE2XyoZoUrd1miPcwWfMkmFPUMEWZ`
- **Faucet API:** `POST https://pm-amm-devnet.vercel.app/api/faucet`

---

## Security & Resolution Honesty
- **Devnet-only burner keys:** Browser burner keys live in `localStorage` strictly for Devnet testing; never paste mainnet keys.
- **Resolution authority transparency:** Markets created by `perppulse-resolver.cjs` are resolved deterministically after `endTs` by comparing the 3-venue median spot price against the strike price and publishing the SHA-256 proof payload. Third-party Devnet markets scanned by the terminal retain their original on-chain authority PDA (displayed in the UI and linked to Solscan Devnet).
