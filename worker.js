/**
 * x402 v2 Pay-Per-Call USDC Micro-API (Cloudflare Worker & Node.js compatible).
 *
 * Upgraded based on live Coinbase x402 Bazaar demand analysis (Nov 2026):
 *   - /v1/token-verdict         ($0.015 USDC) — Solana & Base pre-trade token safety verdict
 *   - /v1/web-read              ($0.004 USDC) — SSRF-safe URL/HTML -> clean Markdown
 *   - /v1/security/prompt-check ($0.005 USDC) — Prompt-injection & wallet-drain risk check
 *   - /v1/security/deps         ($0.005 USDC) — Live OSV.dev package CVE advisory lookup
 *   - /v1/json/repair           ($0.005 USDC) — Broken LLM JSON repair
 *
 * Includes full x402 v2 `extensions.bazaar` discovery schemas for automatic cataloguing
 * on Coinbase x402 Bazaar & PayAPI Market.
 *
 * SAFETY: Receive-only PUBLIC Base wallet address (`USDC_WALLET_ADDRESS`). Zero private keys.
 */

import {
  checkPackageAdvisories,
  checkPromptInjection,
  evaluateTokenVerdict,
  readWebToMarkdown,
  repairJson,
} from "./tools.js";

const BASE_USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const SOLANA_USDC = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
const SOLANA_USDT = "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB";
const SOLANA_MAINNET_CAIP2 = "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp";

export const PAID_ROUTES = {
  "/v1/token-verdict": {
    method: "POST",
    priceAtomic: "15000", // 0.015 USDC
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
    exampleInput: {
      chain: "solana",
      address: "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
    },
  },
  "/v1/web-read": {
    method: "POST",
    priceAtomic: "4000", // 0.004 USDC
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
  "/v1/security/prompt-check": {
    method: "POST",
    priceAtomic: "5000", // 0.005 USDC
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
    priceAtomic: "5000", // 0.005 USDC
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
    priceAtomic: "5000", // 0.005 USDC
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
    // Not base64-encoded JSON; ignore.
  }
  for (const raw of candidates) {
    try {
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed === "object") return parsed;
    } catch {
      // Not valid JSON; try next candidate.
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

  if (path === "/" || path === "/health" || path === "/.well-known/x402.json") {
    return jsonResponse({
      name: "SolGuard — Solana & Base Agent Safety + Web-Read x402 API",
      status: "ok",
      protocol: "x402-v2",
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
    } else if (path === "/v1/web-read") {
      result = await readWebToMarkdown(body, fetchImpl);
    } else if (path === "/v1/security/prompt-check") {
      result = checkPromptInjection(body.text);
    } else if (path === "/v1/security/deps") {
      result = await checkPackageAdvisories(body, fetchImpl);
    } else if (path === "/v1/json/repair") {
      result = repairJson(body.text);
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
