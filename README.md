# Open-Source Solana & Multichain Developer Tooling (`dev`)

A collection of open-source, MIT-licensed Web3, AI-agent, and Solana developer applications and microservices (**31/31 automated unit tests passing**).

## Packages

| Package | Description | Tests | Live Portal / Branch |
|---|---|---|---|
| [`packages/perppulse-solana-devnet`](./packages/perppulse-solana-devnet) | **PerpPulse** — Solana Devnet `pm-AMM` binary option pricing, Black-Scholes `N(d2)` fair-value engine, 3-venue median oracle & 1-tap burner wallet terminal | `6/6 PASS` | `perppulse` · `/` |
| [`packages/solguard-x402-worker`](./packages/solguard-x402-worker) | **SolGuard x402 Worker v2.0** — Zero-dependency Cloudflare Worker serving 10 HTTP 402 (`x402 v2`) agent safety, DeFi & utility endpoints (Solana USDC/USDT + Base USDC) + MCP/OpenAPI/A2A discovery | `16/16 PASS` | `solguard-x402` · `/x402/` |
| [`packages/solguard-mcp-bridge`](./packages/solguard-mcp-bridge) | **SolGuard MCP Bridge** — Zero-dependency Model Context Protocol (`stdio`) server connecting Claude Desktop, Cursor & Windsurf directly to all 10 `SolGuard x402` tools | `4/4 PASS` | `main` |
| [`packages/cctp-v2-payout-router`](./packages/cctp-v2-payout-router) | **CCTP V2 Payout Router** — Multichain USDC Fast/Standard Transfer quoter (live Iris API), cross-VM `bytes32` encoder, CCTP V2 Hooks & batch payout planner | `5/5 PASS` | `cctp-v2-router` · `/cctp/` |

## Security
- Zero private keys or secrets are committed anywhere in this repository.
- All Solana Devnet tools operate strictly on Devnet test collateral (`mUSDC`).

## License
MIT
