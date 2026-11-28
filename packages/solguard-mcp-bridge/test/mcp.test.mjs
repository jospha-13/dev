import assert from "node:assert/strict";
import test from "node:test";
import { handleRpcMessage } from "../bin/solguard-mcp.mjs";

test("MCP initialize returns protocol metadata", async () => {
  const res = await handleRpcMessage({ jsonrpc: "2.0", id: 1, method: "initialize" });
  assert.equal(res.result.serverInfo.name, "solguard-mcp-bridge");
});

test("MCP tools/list exposes all 10 SolGuard x402 paid tools", async () => {
  const res = await handleRpcMessage({ jsonrpc: "2.0", id: 2, method: "tools/list" });
  assert.equal(res.result.tools.length, 10);
  assert.ok(res.result.tools.some((t) => t.name === "solguard_pm_amm_edge"));
  assert.ok(res.result.tools.some((t) => t.name === "solguard_wallet_risk_screen"));
});

test("MCP tools/call surfaces x402 HTTP 402 payment requirement cleanly when unpaid", async () => {
  const mockFetch = async () =>
    new Response(JSON.stringify({ x402Version: 2, accepts: [{ network: "eip155:8453" }] }), {
      status: 402,
      headers: { "PAYMENT-REQUIRED": "base64_req" },
    });
  const res = await handleRpcMessage(
    {
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: { name: "solguard_spot_median", arguments: { asset: "SOL" } },
    },
    { apiUrl: "https://api.test", fetchImpl: mockFetch }
  );
  assert.equal(res.result.isError, true);
  const parsed = JSON.parse(res.result.content[0].text);
  assert.equal(parsed.status, 402);
  assert.equal(parsed.payment_required_header, "base64_req");
});

test("MCP tools/call forwards PAYMENT-SIGNATURE and returns paid JSON result", async () => {
  let seenSig = "";
  const mockFetch = async (_url, init) => {
    seenSig = init.headers["PAYMENT-SIGNATURE"];
    return new Response(JSON.stringify({ verdict: "SAFE", risk_score: 0 }), { status: 200 });
  };
  const res = await handleRpcMessage(
    {
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: { name: "solguard_wallet_risk_screen", arguments: { chain: "solana", to: "7E1wB862XAQSTx6NFeJzAFCoUrz4Bb8NrenB5w45JqoY" } },
    },
    { apiUrl: "https://api.test", paymentSignature: "signed_x402_payload", fetchImpl: mockFetch }
  );
  assert.equal(seenSig, "signed_x402_payload");
  assert.equal(res.result.isError, false);
  assert.equal(JSON.parse(res.result.content[0].text).verdict, "SAFE");
});
