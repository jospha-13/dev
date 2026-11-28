# Open-Source Solana & Multichain Developer Tooling (`dev`)

A collection of open-source, MIT-licensed Web3 & Solana developer applications and microservices.

## Packages

| Package | Description | Tests | Standalone Deploy Branch |
|---|---|---|---|
| [`packages/perppulse-solana-devnet`](./packages/perppulse-solana-devnet) | **PerpPulse** — Solana Devnet `pm-AMM` binary option pricing, Black-Scholes `N(d2)` fair-value engine, 3-venue median oracle & 1-tap burner wallet terminal | `6/6 PASS` | `perppulse` |
| [`packages/cctp-v2-payout-router`](./packages/cctp-v2-payout-router) | **CCTP V2 Payout Router** — Multichain USDC Fast/Standard Transfer quoter (live Iris API), cross-VM `bytes32` encoder, CCTP V2 Hooks & batch payout planner | `5/5 PASS` | `cctp-v2-router` |
| [`packages/solguard-x402-worker`](./packages/solguard-x402-worker) | **SolGuard x402 Worker** — Zero-dependency Cloudflare Worker serving 10 HTTP 402 (`x402 v2`) agent safety & utility endpoints (Solana USDC/USDT + Base USDC) | `16/16 PASS` | `solguard-x402` |

## Security
- Zero private keys or secrets are committed anywhere in this repository.
- All Solana Devnet tools operate strictly on Devnet test collateral (`mUSDC`).

## License
MIT
