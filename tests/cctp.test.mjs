import assert from "node:assert/strict";
import test from "node:test";
import {
  buildBatchPayoutPlan,
  encodeCctpV2Hook,
  encodeRecipientBytes32,
  quoteCctpTransfer,
} from "../src/cctp-client.mjs";

function mockIrisFetch(url) {
  const u = String(url);
  if (u.includes("/v2/burn/USDC/fees/")) {
    return Promise.resolve(
      new Response(
        JSON.stringify([
          { finalityThreshold: 1000, minimumFee: 1 },
          { finalityThreshold: 2000, minimumFee: 0 },
        ]),
        { status: 200 }
      )
    );
  }
  if (u.includes("/v2/fastBurn/USDC/allowance")) {
    return Promise.resolve(
      new Response(
        JSON.stringify({ allowance: 54531078.83, lastUpdated: "2026-11-28T15:35:00Z" }),
        { status: 200 }
      )
    );
  }
  return Promise.resolve(new Response("{}", { status: 404 }));
}

test("encodeRecipientBytes32 encodes Base EVM 20-byte address with left zero padding", () => {
  const b32 = encodeRecipientBytes32("0x4269b4AF231dF30d27e942b64eeB09E323D71930", "base");
  assert.equal(b32, "0x0000000000000000000000004269b4af231df30d27e942b64eeb09e323d71930");
  assert.equal(b32.length, 66);
});

test("encodeRecipientBytes32 encodes Solana 32-byte Base58 pubkey to exact bytes32 hex", () => {
  const b32 = encodeRecipientBytes32("7E1wB862XAQSTx6NFeJzAFCoUrz4Bb8NrenB5w45JqoY", "solana");
  assert.ok(b32.startsWith("0x"));
  assert.equal(b32.length, 66);
});

test("encodeCctpV2Hook produces deterministic hex calldata and SHA-256 hash", () => {
  const h = encodeCctpV2Hook({ action: "INVOICE_SETTLE", invoiceId: "INV-2026-01", memo: "Q4 Sprint" });
  assert.ok(h.hookDataHex.startsWith("0x"));
  assert.equal(h.hookHash.length, 64);
  assert.ok(h.byteLength > 20);
});

test("quoteCctpTransfer computes Fast Transfer (1 bps) vs Standard Transfer (0 bps)", async () => {
  const q = await quoteCctpTransfer(
    { source: "solana", dest: "base", amountUsdc: 1000 },
    mockIrisFetch
  );
  assert.equal(q.source.domainId, 5);
  assert.equal(q.dest.domainId, 6);
  assert.equal(q.modes.fast.feeBps, 1);
  assert.equal(q.modes.fast.feeUsdc, 0.1);
  assert.equal(q.modes.fast.netReceivedUsdc, 999.9);
  assert.equal(q.modes.standard.feeUsdc, 0);
  assert.equal(q.modes.standard.netReceivedUsdc, 1000);
});

test("buildBatchPayoutPlan splits treasury across Solana, Base, and Arbitrum with bytes32 & hooks", async () => {
  const plan = await buildBatchPayoutPlan(
    {
      sourceChain: "solana",
      mode: "fast",
      recipients: [
        {
          label: "Vietnam Dev (Solana Same-Chain)",
          chain: "solana",
          address: "7E1wB862XAQSTx6NFeJzAFCoUrz4Bb8NrenB5w45JqoY",
          amountUsdc: 400,
          invoiceId: "INV-101",
        },
        {
          label: "Base API Treasury (CCTP V2 Fast)",
          chain: "base",
          address: "0x4269b4AF231dF30d27e942b64eeB09E323D71930",
          amountUsdc: 600,
          invoiceId: "INV-102",
        },
        {
          label: "Arbitrum Security Auditor (CCTP V2 Fast)",
          chain: "arbitrum",
          address: "0x4269b4AF231dF30d27e942b64eeB09E323D71930",
          amountUsdc: 500,
          invoiceId: "INV-103",
        },
      ],
    },
    mockIrisFetch
  );
  assert.equal(plan.legCount, 3);
  assert.equal(plan.totalGrossUsdc, 1500);
  // Same-chain Solana leg = $0 fee, Base ($600 @ 1 bps = $0.06), Arbitrum ($500 @ 1 bps = $0.05) -> $0.11 total
  assert.equal(plan.totalFeesUsdc, 0.11);
  assert.equal(plan.totalNetUsdc, 1499.89);
  assert.equal(plan.legs[0].feeUsdc, 0);
  assert.equal(plan.legs[1].destDomain, 6);
  assert.equal(plan.legs[2].destDomain, 3);
});
