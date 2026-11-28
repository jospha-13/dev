# SolGuard x402 Worker

Zero-dependency Cloudflare Worker implementing HTTP 402 (`x402 v2` + `extensions.bazaar`) for AI agent safety and web utility endpoints across Solana USDC, Solana USDT, and Base USDC.

## Endpoints
- `GET /` · `GET /health` · `GET /.well-known/x402.json` — Discovery manifest
- `POST /v1/token-verdict` — Solana & Base pre-trade token safety & liquidity verdict (DexScreener + RugCheck/GoPlus)
- `POST /v1/web-read` — SSRF-hardened URL/HTML to Markdown converter
- `POST /v1/security/prompt-check` — Deterministic prompt-injection & wallet-drain risk scanner
- `POST /v1/security/deps` — Live OSV.dev package vulnerability advisory check
- `POST /v1/json/repair` — Deterministic malformed LLM JSON repair

## Verify & Deploy
```bash
npm test
npx wrangler deploy
```
