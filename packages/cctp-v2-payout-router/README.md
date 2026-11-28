# CircleFlow — Multichain Circle CCTP V2 Fast-Transfer, Hooks & Agentic USDC Payout Router

> **Target Funding Programs (Nov–Dec 2026):**
> - **Circle Developer Grants Program** (Milestone-based USDC grants for Payments, Treasury, Agentic Economy & Arc integrations — Rolling Open)
> - **DoraHacks Circle / Arc Microgrants** (Next wave — $500–$1,500 USDC per qualifying track)
> - **Solana Foundation Agentic Payments Hackathon** (Upcoming $50,000 theme on `hackathons.solana.com`)

---

## What CircleFlow Solves

Global freelancers, Web3 teams, and AI agents earn USDC on one chain (e.g., **Solana**) but pay contractors, cloud invoices, or `x402` APIs on **Base**, **Arbitrum**, **OP Mainnet**, and **Ethereum**. Wrapped bridges introduce pool slippage, liquidity fragmentation, and custodian risk.

**CircleFlow** integrates directly with **Circle's live CCTP V2 Iris API (`iris-api.circle.com`)** to provide:
1. **Live Fast Transfer vs. Standard Transfer Quoting:** Queries `GET /v2/burn/USDC/fees/{src}/{dst}` and `GET /v2/fastBurn/USDC/allowance` in real time to compare `minFinalityThreshold = 1000` (8–20s settlement, 1 bps fee) against `minFinalityThreshold = 2000` (0 bps fee).
2. **Cross-VM `bytes32` Recipient Encoding:** Deterministically converts both **Solana 32-byte Base58 pubkeys** and **EVM 20-byte addresses** into canonical CCTP V2 `bytes32` recipients.
3. **CCTP V2 Destination Hooks Payload Generator:** Encodes verifiable SHA-256 `INVOICE_SETTLE` / `X402_TOPUP` Hook calldata attached to each burn message for automated post-mint accounting.
4. **One-Treasury Batch Multichain Payout Engine (`POST /api/payouts/plan`):** Splits a single USDC balance across multiple chains with zero same-chain bridge overhead and exact per-leg Iris fee accounting.

---

## Architecture Diagram

```mermaid
flowchart LR
    T["Treasury / AI Agent (Solana or Base USDC)"] --> API["CircleFlow Router API (src/server.mjs)"]
    API --> IRIS["Circle Iris CCTP V2 API (fees, fastBurn allowance, messages, publicKeys)"]
    API --> ENC["Cross-VM bytes32 Encoder + CCTP V2 Hook Builder"]
    ENC --> BURN["Source TokenMessengerV2 (depositForBurn + Hook Metadata)"]
    BURN --> ATT["Circle Iris Attestation (Finality 1000 Fast / 2000 Standard)"]
    ATT --> MINT["Dest MessageTransmitterV2 (Native USDC Mint + Post-Mint Hook)"]
```

---

## Quick Verification

```bash
npm test      # 5/5 unit tests PASS (EVM & Solana bytes32, Hook encoding, Fast/Standard quote, Batch plan)
npm run probe # Live HTTP 200 quote from https://iris-api.circle.com/v2/burn/USDC/fees/5/6
npm start     # Launch REST API on http://0.0.0.0:8787
```
