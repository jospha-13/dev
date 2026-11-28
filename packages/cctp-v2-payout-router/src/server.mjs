/**
 * CircleFlow HTTP API Server (Zero external dependencies — Node.js 22 native).
 * Exposes live Circle CCTP V2 quoting, Iris attestation lookup, and multichain payout planning.
 */

import http from "node:http";
import {
  CCTP_DOMAINS,
  buildBatchPayoutPlan,
  fetchFastBurnAllowance,
  fetchIrisPublicKeys,
  fetchMessageAttestation,
  quoteCctpTransfer,
} from "./cctp-client.mjs";

function sendJson(res, status, data) {
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
  });
  res.end(JSON.stringify(data, null, 2));
}

async function readBody(req) {
  const chunks = [];
  for await (const ch of req) chunks.push(ch);
  const raw = Buffer.concat(chunks).toString("utf8").trim();
  return raw ? JSON.parse(raw) : {};
}

export async function handleApiRequest(req, res, fetchImpl = globalThis.fetch) {
  if (req.method === "OPTIONS") {
    res.writeHead(204, {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type",
    });
    res.end();
    return;
  }

  const url = new URL(req.url, "http://localhost");
  const path = url.pathname.replace(/\/$/, "") || "/";

  try {
    if (path === "/" || path === "/health") {
      return sendJson(res, 200, {
        name: "CircleFlow — Multichain Circle CCTP V2 Fast-Transfer & Payout Router",
        status: "ok",
        domains: CCTP_DOMAINS,
        endpoints: [
          "GET /api/cctp/quote?source=solana&dest=base&amount=500",
          "GET /api/cctp/allowance",
          "GET /api/cctp/public-keys",
          "GET /api/cctp/attestation?sourceDomain=5&txHash=...",
          "POST /api/payouts/plan",
        ],
      });
    }

    if (path === "/api/cctp/quote" && req.method === "GET") {
      const source = url.searchParams.get("source") || "solana";
      const dest = url.searchParams.get("dest") || "base";
      const amount = Number(url.searchParams.get("amount") || "100");
      const env = url.searchParams.get("env") || "mainnet";
      const quote = await quoteCctpTransfer({ source, dest, amountUsdc: amount, env }, fetchImpl);
      return sendJson(res, 200, quote);
    }

    if (path === "/api/cctp/allowance" && req.method === "GET") {
      const env = url.searchParams.get("env") || "mainnet";
      const data = await fetchFastBurnAllowance({ env, fetchImpl });
      return sendJson(res, 200, data);
    }

    if (path === "/api/cctp/public-keys" && req.method === "GET") {
      const env = url.searchParams.get("env") || "mainnet";
      const data = await fetchIrisPublicKeys({ env, fetchImpl });
      return sendJson(res, 200, data);
    }

    if (path === "/api/cctp/attestation" && req.method === "GET") {
      const sourceDomain = url.searchParams.get("sourceDomain");
      const txHash = url.searchParams.get("txHash");
      const env = url.searchParams.get("env") || "mainnet";
      if (!sourceDomain || !txHash) {
        return sendJson(res, 400, { error: "Missing required query params: sourceDomain, txHash" });
      }
      const data = await fetchMessageAttestation(sourceDomain, txHash, { env, fetchImpl });
      return sendJson(res, 200, data);
    }

    if (path === "/api/payouts/plan" && req.method === "POST") {
      const body = await readBody(req);
      const plan = await buildBatchPayoutPlan(body, fetchImpl);
      return sendJson(res, 200, plan);
    }

    return sendJson(res, 404, { error: "Not Found" });
  } catch (err) {
    return sendJson(res, 400, { error: err.message });
  }
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const port = Number(process.env.PORT || 8787);
  const server = http.createServer((req, res) => handleApiRequest(req, res));
  server.listen(port, "0.0.0.0", () => {
    console.log(`CircleFlow CCTP V2 API listening on http://0.0.0.0:${port}`);
  });
}
