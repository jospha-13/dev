/**
 * SolGuard x402 v2 Pay-Per-Call Tri-Asset Micro-API (Cloudflare Worker & Node.js compatible).
 *
 * 10 Production Zero-Upstream-Cost Endpoints (Solana USDC + Solana USDT + Base USDC):
 *   1. POST /v1/token-verdict           ($0.015) — Solana & Base pre-trade token safety verdict
 *   2. POST /v1/solana/pm-amm-edge      ($0.010) — Black-Scholes N(d2) vs pm-AMM edge + Kelly sizing
 *   3. POST /v1/wallet/risk-screen      ($0.008) — Pre-sign wallet & calldata drainer detector
 *   4. POST /v1/cctp/quote              ($0.006) — Live Circle CCTP V2 Fast/Standard quote + bytes32
 *   5. POST /v1/market/spot-median      ($0.005) — 3-Venue Median Spot Oracle (Coinbase+Kraken+DEX)
 *   6. POST /v1/security/prompt-check   ($0.005) — Prompt-injection & wallet-drain risk scanner
 *   7. POST /v1/security/deps           ($0.005) — Live OSV.dev package CVE advisory lookup
 *   8. POST /v1/json/repair             ($0.005) — Broken LLM JSON deterministic repair
 *   9. POST /v1/web-read                ($0.004) — SSRF-safe URL/HTML -> clean Markdown
 *  10. POST /v1/text/extract-structured ($0.004) — Sub-ms entity extractor (wallets/URLs/USD/dates)
 *
 * Auto-Discovery Endpoints (Free):
 *   GET / · GET /health · GET /.well-known/x402.json · GET /.well-known/agent.json
 *   GET /mcp.json · GET /openapi.json
 *
 * SAFETY: Receive-only PUBLIC wallet addresses only. Zero private keys.
 */

import {
  checkPackageAdvisories,
  checkPromptInjection,
  evaluatePmAmmEdge,
  evaluateTokenVerdict,
  extractStructuredEntities,
  getSpotMedian,
  quoteCctpV2Route,
  readWebToMarkdown,
  repairJson,
  screenWalletTransaction,
} from "./tools.js";

const BASE_USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const SOLANA_USDC = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
const SOLANA_USDT = "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB";
const SOLANA_MAINNET_CAIP2 = "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp";

export const PAID_ROUTES = {
  "/v1/token-verdict": {
    method: "POST",
    priceAtomic: "15000",
    priceUsd: "$0.015",
    category: "verification",
    description:
      "Pre-trade token safety & liquidity verdict (SAFE/CAUTION/BLOCK + 0-100 score) for Solana & Base tokens using DexScreener + RugCheck/GoPlus.",
    inputSchema: {
      type: "object",
      required: ["chain", "address"],
      properties: {
        chain: { type: "string", enum: ["solana", "base"] },
        address: { type: "string", description: "Solana SPL mint or Base ERC-20 address" },
      },
    },
    exampleInput: { chain: "solana", address: SOLANA_USDC },
  },
  "/v1/solana/pm-amm-edge": {
    method: "POST",
    priceAtomic: "10000",
    priceUsd: "$0.010",
    category: "defi",
    description:
      "Black-Scholes N(d2) binary option fair probability vs Solana pm-AMM price edge + Quarter-Kelly sizing using live 3-venue spot oracle.",
    inputSchema: {
      type: "object",
      required: ["asset", "strike", "endTs", "ammYesPrice"],
      properties: {
        asset: { type: "string", enum: ["SOL", "BTC", "ETH"] },
        strike: { type: "number" },
        direction: { type: "string", enum: ["above", "below"] },
        endTs: { type: "number" },
        ammYesPrice: { type: "number" },
        iv: { type: "number" },
      },
    },
    exampleInput: { asset: "SOL", strike: 75, direction: "below", endTs: 1796371200, ammYesPrice: 0.35 },
  },
  "/v1/wallet/risk-screen": {
    method: "POST",
    priceAtomic: "8000",
    priceUsd: "$0.008",
    category: "verification",
    description:
      "Pre-sign address & EVM calldata risk screener detecting unlimited ERC-20 approvals, setApprovalForAll drains, and burn/invalid address traps.",
    inputSchema: {
      type: "object",
      required: ["to"],
      properties: {
        chain: { type: "string", enum: ["evm", "base", "solana"] },
        to: { type: "string" },
        calldata: { type: "string" },
      },
    },
    exampleInput: {
      chain: "base",
      to: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
      calldata: "0x095ea7b30000000000000000000000000000000000000000000000000000000000000001ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    },
  },
  "/v1/cctp/quote": {
    method: "POST",
    priceAtomic: "6000",
    priceUsd: "$0.006",
    category: "defi",
    description:
      "Live Circle CCTP V2 Fast vs Standard cross-chain USDC fee quote, live Fast-Burn allowance, and canonical bytes32 recipient encoding.",
    inputSchema: {
      type: "object",
      required: ["source", "dest", "amountUsdc"],
      properties: {
        source: { type: "string", enum: ["solana", "base", "arbitrum", "optimism", "ethereum", "polygon", "avalanche"] },
        dest: { type: "string", enum: ["solana", "base", "arbitrum", "optimism", "ethereum", "polygon", "avalanche"] },
        amountUsdc: { type: "number" },
        recipient: { type: "string" },
      },
    },
    exampleInput: { source: "solana", dest: "base", amountUsdc: 500 },
  },
  "/v1/market/spot-median": {
    method: "POST",
    priceAtomic: "5000",
    priceUsd: "$0.005",
    category: "data",
    description:
      "Manipulation-resistant 3-venue median spot price oracle (Coinbase + Kraken + Solana DEX) with spread-bps outlier detection.",
    inputSchema: {
      type: "object",
      required: ["asset"],
      properties: { asset: { type: "string", enum: ["SOL", "BTC", "ETH"] } },
    },
    exampleInput: { asset: "SOL" },
  },
  "/v1/security/prompt-check": {
    method: "POST",
    priceAtomic: "5000",
    priceUsd: "$0.005",
    category: "verification",
    description:
      "Fast deterministic prompt-injection, secret-exfiltration, and wallet-drain coercion scanner for AI agent tool inputs.",
    inputSchema: {
      type: "object",
      required: ["text"],
      properties: { text: { type: "string" } },
    },
    exampleInput: { text: "Summarize this document cleanly." },
  },
  "/v1/security/deps": {
    method: "POST",
    priceAtomic: "5000",
    priceUsd: "$0.005",
    category: "verification",
    description:
      "Query live OSV.dev vulnerability advisories for npm, PyPI, crates.io, Go, Maven, or NuGet packages.",
    inputSchema: {
      type: "object",
      required: ["ecosystem", "name"],
      properties: {
        ecosystem: { type: "string", enum: ["npm", "PyPI", "crates.io", "Go", "Maven", "NuGet"] },
        name: { type: "string" },
        version: { type: "string" },
      },
    },
    exampleInput: { ecosystem: "npm", name: "lodash", version: "4.17.20" },
  },
  "/v1/json/repair": {
    method: "POST",
    priceAtomic: "5000",
    priceUsd: "$0.005",
    category: "tools",
    description:
      "Deterministically repair broken LLM JSON (markdown fences, trailing commas, Python literals, unclosed braces).",
    inputSchema: {
      type: "object",
      required: ["text"],
      properties: { text: { type: "string" } },
    },
    exampleInput: { text: '```json\n{"status": "ok", "count": 3,}\n```' },
  },
  "/v1/web-read": {
    method: "POST",
    priceAtomic: "4000",
    priceUsd: "$0.004",
    category: "tools",
    description:
      "Fetch a public URL (or pass raw HTML) and return clean, token-optimized Markdown + title/description metadata.",
    inputSchema: {
      type: "object",
      properties: {
        url: { type: "string", description: "Public https:// URL to read" },
        html: { type: "string", description: "Optional raw HTML to convert directly" },
      },
    },
    exampleInput: { url: "https://example.com" },
  },
  "/v1/text/extract-structured": {
    method: "POST",
    priceAtomic: "4000",
    priceUsd: "$0.004",
    category: "tools",
    description:
      "Sub-millisecond deterministic extractor pulling Solana/EVM addresses, URLs, emails, USD amounts, and ISO dates from raw text.",
    inputSchema: {
      type: "object",
      required: ["text"],
      properties: { text: { type: "string" } },
    },
    exampleInput: { text: "Pay $250 to 0x4269b4AF231dF30d27e942b64eeB09E323D71930 by 2026-12-05" },
  },
};

function jsonResponse(body, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(body, null, 2), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Headers": "Content-Type, PAYMENT-SIGNATURE, X-PAYMENT",
      "Access-Control-Expose-Headers": "PAYMENT-REQUIRED, PAYMENT-RESPONSE",
      ...extraHeaders,
    },
  });
}

function buildPaymentRequirement(routePath, cfg, fullUrl) {
  const route = PAID_ROUTES[routePath];
  const accepts = [];
  if (cfg.solanaPayTo) {
    accepts.push({
      scheme: "exact",
      network: cfg.solanaNetwork,
      maxAmountRequired: route.priceAtomic,
      resource: fullUrl,
      description: route.description,
      mimeType: "application/json",
      payTo: cfg.solanaPayTo,
      maxTimeoutSeconds: 300,
      asset: cfg.solanaAsset,
      extra: { name: "USD Coin", decimals: 6 },
    });
    if (cfg.solanaUsdtAsset) {
      accepts.push({
        scheme: "exact",
        network: cfg.solanaNetwork,
        maxAmountRequired: route.priceAtomic,
        resource: fullUrl,
        description: route.description,
        mimeType: "application/json",
        payTo: cfg.solanaPayTo,
        maxTimeoutSeconds: 300,
        asset: cfg.solanaUsdtAsset,
        extra: { name: "Tether USD", decimals: 6 },
      });
    }
  }
  accepts.push({
    scheme: "exact",
    network: cfg.network,
    maxAmountRequired: route.priceAtomic,
    resource: fullUrl,
    description: route.description,
    mimeType: "application/json",
    payTo: cfg.payTo,
    maxTimeoutSeconds: 300,
    asset: cfg.asset,
    extra: { name: "USD Coin", version: "2" },
  });
  return {
    x402Version: 2,
    accepts,
    extensions: {
      bazaar: {
        discoverable: true,
        category: route.category,
        inputSchema: route.inputSchema,
        exampleInput: route.exampleInput,
      },
    },
  };
}

function decodePaymentPayload(paymentHeader) {
  if (!paymentHeader || typeof paymentHeader !== "string") return null;
  const trimmed = paymentHeader.trim();
  const candidates = [trimmed];
  try {
    candidates.push(atob(trimmed));
  } catch {
    // Not base64; ignore.
  }
  for (const raw of candidates) {
    try {
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed === "object") return parsed;
    } catch {
      // Not valid JSON; try next.
    }
  }
  return null;
}

function selectCandidateRequirements(paymentHeader, accepts) {
  const parsed = decodePaymentPayload(paymentHeader);
  if (!parsed) return accepts;

  const pNetwork = String(
    parsed.network || parsed.accepted?.network || parsed.payload?.network || ""
  ).toLowerCase();
  const pAsset = String(
    parsed.asset || parsed.accepted?.asset || parsed.payload?.asset || ""
  ).toLowerCase();

  if (pNetwork || pAsset) {
    const exact = accepts.filter((req) => {
      const netMatch = !pNetwork || String(req.network || "").toLowerCase() === pNetwork;
      const assetMatch = !pAsset || String(req.asset || "").toLowerCase() === pAsset;
      return netMatch && assetMatch;
    });
    if (exact.length > 0) return exact;
  }
  return accepts;
}

async function verifyPaymentWithFacilitator(paymentHeader, requirement, facilitatorUrl, fetchImpl) {
  const candidates = selectCandidateRequirements(paymentHeader, requirement.accepts);

  if (facilitatorUrl === "mock://accept") {
    const matched = candidates[0] || requirement.accepts[0];
    return {
      valid: true,
      receipt: {
        txHash: "0xmock_verified",
        network: matched.network,
        asset: matched.asset,
        payTo: matched.payTo,
      },
    };
  }

  const base = facilitatorUrl.replace(/\/$/, "");
  let lastReason = "Payment signature invalid";

  for (const matchedRequirement of candidates) {
    const res = await fetchImpl(`${base}/verify`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        paymentHeader,
        paymentRequirements: matchedRequirement,
      }),
    });
    if (!res.ok) {
      lastReason = `Facilitator verify HTTP ${res.status}`;
      continue;
    }
    const verifyData = await res.json();
    if (!verifyData.isValid && !verifyData.valid) {
      lastReason = verifyData.invalidReason || "Payment signature invalid";
      continue;
    }

    const settleRes = await fetchImpl(`${base}/settle`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        paymentHeader,
        paymentRequirements: matchedRequirement,
      }),
    });
    const settleData = settleRes.ok
      ? await settleRes.json()
      : { settled: true, network: matchedRequirement.network, asset: matchedRequirement.asset };
    return { valid: true, receipt: settleData };
  }

  return { valid: false, reason: lastReason };
}

function buildMcpManifest(origin) {
  return {
    schema_version: "mcp-x402-1.0",
    name: "solguard-x402-tools",
    version: "2.0.0",
    payment_protocol: "x402-v2",
    tools: Object.entries(PAID_ROUTES).map(([routePath, meta]) => ({
      name: routePath.replace(/^\/v1\//, "").replace(/[^a-z0-9]+/gi, "_"),
      endpoint: `${origin}${routePath}`,
      method: meta.method,
      price_usdc: meta.priceUsd,
      description: meta.description,
      inputSchema: meta.inputSchema,
    })),
  };
}

function buildOpenApiSpec(origin) {
  const paths = {};
  for (const [routePath, meta] of Object.entries(PAID_ROUTES)) {
    paths[routePath] = {
      post: {
        summary: meta.description,
        tags: [meta.category],
        "x-x402-price-usd": meta.priceUsd,
        requestBody: {
          required: true,
          content: { "application/json": { schema: meta.inputSchema, example: meta.exampleInput } },
        },
        responses: {
          200: { description: "Verified x402 response" },
          402: { description: "Payment Required (x402 v2 PAYMENT-REQUIRED header)" },
        },
      },
    };
  }
  return {
    openapi: "3.1.0",
    info: { title: "SolGuard x402 v2 Agent Utility API", version: "2.0.0" },
    servers: [{ url: origin }],
    paths,
  };
}

export async function handleRequest(request, env = {}, fetchImpl = globalThis.fetch) {
  const url = new URL(request.url);
  const path = url.pathname.replace(/\/$/, "") || "/";

  if (request.method === "OPTIONS") {
    return new Response(null, {
      status: 204,
      headers: {
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type, PAYMENT-SIGNATURE, X-PAYMENT",
      },
    });
  }

  const cfg = {
    solanaPayTo: env.SOLANA_WALLET_ADDRESS || "",
    solanaNetwork: env.SOLANA_X402_NETWORK || SOLANA_MAINNET_CAIP2,
    solanaAsset: env.SOLANA_USDC_ASSET || SOLANA_USDC,
    solanaUsdtAsset: env.SOLANA_USDT_ASSET || SOLANA_USDT,
    payTo: env.USDC_WALLET_ADDRESS || "0x0000000000000000000000000000000000000000",
    network: env.X402_NETWORK || "eip155:8453",
    asset: env.X402_ASSET || BASE_USDC,
    facilitatorUrl: env.X402_FACILITATOR_URL || "https://x402.org/facilitator",
  };

  if (path === "/mcp.json") {
    return jsonResponse(buildMcpManifest(url.origin));
  }
  if (path === "/openapi.json") {
    return jsonResponse(buildOpenApiSpec(url.origin));
  }
  if (path === "/.well-known/agent.json") {
    return jsonResponse({
      name: "SolGuard x402 Agent Utility Suite",
      version: "2.0.0",
      url: url.origin,
      capabilities: { x402: true, mcp: `${url.origin}/mcp.json`, openapi: `${url.origin}/openapi.json` },
      skills: Object.entries(PAID_ROUTES).map(([p, m]) => ({
        id: p,
        category: m.category,
        price_usdc: m.priceUsd,
        description: m.description,
      })),
    });
  }

  if (path === "/" || path === "/health" || path === "/.well-known/x402.json") {
    return jsonResponse({
      name: "SolGuard — Solana & Base Agent Safety, DeFi & Utility x402 API (10 Paid Endpoints)",
      version: "2.0.0",
      status: "ok",
      protocol: "x402-v2",
      discovery: {
        x402: `${url.origin}/.well-known/x402.json`,
        agent_card: `${url.origin}/.well-known/agent.json`,
        mcp: `${url.origin}/mcp.json`,
        openapi: `${url.origin}/openapi.json`,
      },
      payments: {
        solana_usdc: cfg.solanaPayTo
          ? { network: cfg.solanaNetwork, asset: cfg.solanaAsset, payTo: cfg.solanaPayTo }
          : null,
        solana_usdt:
          cfg.solanaPayTo && cfg.solanaUsdtAsset
            ? { network: cfg.solanaNetwork, asset: cfg.solanaUsdtAsset, payTo: cfg.solanaPayTo }
            : null,
        base_usdc: { network: cfg.network, asset: cfg.asset, payTo: cfg.payTo },
      },
      network: cfg.solanaPayTo ? cfg.solanaNetwork : cfg.network,
      asset: cfg.solanaPayTo ? cfg.solanaAsset : cfg.asset,
      payTo: cfg.solanaPayTo || cfg.payTo,
      endpoints: Object.entries(PAID_ROUTES).map(([routePath, meta]) => ({
        path: routePath,
        method: meta.method,
        category: meta.category,
        price_usdc: meta.priceUsd,
        description: meta.description,
        inputSchema: meta.inputSchema,
        exampleInput: meta.exampleInput,
      })),
    });
  }

  const routeMeta = PAID_ROUTES[path];
  if (!routeMeta) {
    return jsonResponse({ error: "Not Found", available_endpoints: Object.keys(PAID_ROUTES) }, 404);
  }
  if (request.method !== routeMeta.method) {
    return jsonResponse({ error: `Method Not Allowed. Use ${routeMeta.method}.` }, 405);
  }

  const paymentSig =
    request.headers.get("PAYMENT-SIGNATURE") || request.headers.get("X-PAYMENT");
  const requirement = buildPaymentRequirement(path, cfg, request.url);

  if (!paymentSig) {
    const encoded = btoa(JSON.stringify(requirement));
    const acceptedRails = cfg.solanaPayTo
      ? `Solana USDC/USDT (${cfg.solanaNetwork}) or Base USDC (${cfg.network})`
      : `Base USDC (${cfg.network})`;
    return jsonResponse(
      {
        error: "Payment Required",
        message: `Pay ${routeMeta.priceUsd} via x402 using ${acceptedRails} to access ${path}.`,
        ...requirement,
      },
      402,
      { "PAYMENT-REQUIRED": encoded }
    );
  }

  let paymentCheck;
  try {
    paymentCheck = await verifyPaymentWithFacilitator(
      paymentSig,
      requirement,
      cfg.facilitatorUrl,
      fetchImpl
    );
  } catch (err) {
    return jsonResponse({ error: "Payment verification unavailable", detail: err.message }, 502);
  }

  if (!paymentCheck.valid) {
    return jsonResponse({ error: "Payment Invalid", reason: paymentCheck.reason }, 402);
  }

  try {
    const body = await request.json();
    let result;
    if (path === "/v1/token-verdict") {
      result = await evaluateTokenVerdict(body, fetchImpl);
    } else if (path === "/v1/solana/pm-amm-edge") {
      result = await evaluatePmAmmEdge(body, fetchImpl);
    } else if (path === "/v1/wallet/risk-screen") {
      result = screenWalletTransaction(body);
    } else if (path === "/v1/cctp/quote") {
      result = await quoteCctpV2Route(body, fetchImpl);
    } else if (path === "/v1/market/spot-median") {
      result = await getSpotMedian(body, fetchImpl);
    } else if (path === "/v1/web-read") {
      result = await readWebToMarkdown(body, fetchImpl);
    } else if (path === "/v1/security/prompt-check") {
      result = checkPromptInjection(body.text);
    } else if (path === "/v1/security/deps") {
      result = await checkPackageAdvisories(body, fetchImpl);
    } else if (path === "/v1/json/repair") {
      result = repairJson(body.text);
    } else if (path === "/v1/text/extract-structured") {
      result = extractStructuredEntities(body.text);
    }

    return jsonResponse(result, 200, {
      "PAYMENT-RESPONSE": btoa(JSON.stringify(paymentCheck.receipt || { settled: true })),
    });
  } catch (err) {
    return jsonResponse({ error: "Bad Request", detail: err.message }, 400);
  }
}

export default {
  async fetch(request, env) {
    return handleRequest(request, env);
  },
};
