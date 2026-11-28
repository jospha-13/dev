#!/usr/bin/env node
/**
 * SolGuard MCP Bridge — Zero-Dependency Model Context Protocol (JSON-RPC 2.0 stdio) Server.
 *
 * Exposes all 10 SolGuard x402 v2.0 paid endpoints directly as native MCP tools for
 * Claude Desktop, Cursor, Windsurf, Cline, and autonomous AI agents.
 *
 * Environment variables:
 *   SOLGUARD_API_URL          - Deployed SolGuard Cloudflare Worker base URL
 *   SOLGUARD_PAYMENT_SIGNATURE - Optional x402 PAYMENT-SIGNATURE header for paid calls
 */

import readline from "node:readline";

export const MCP_TOOLS = [
  {
    name: "solguard_token_verdict",
    route: "/v1/token-verdict",
    priceUsd: "$0.015",
    description: "Pre-trade Solana & Base token safety + liquidity verdict (SAFE/CAUTION/BLOCK + 0-100 score).",
    inputSchema: {
      type: "object",
      required: ["chain", "address"],
      properties: {
        chain: { type: "string", enum: ["solana", "base"] },
        address: { type: "string" },
      },
    },
  },
  {
    name: "solguard_pm_amm_edge",
    route: "/v1/solana/pm-amm-edge",
    priceUsd: "$0.010",
    description: "Black-Scholes N(d2) binary option fair value vs Solana pm-AMM edge + Quarter-Kelly sizing.",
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
  },
  {
    name: "solguard_wallet_risk_screen",
    route: "/v1/wallet/risk-screen",
    priceUsd: "$0.008",
    description: "Pre-sign wallet address & EVM calldata drainer detector (MAX approve, setApprovalForAll, burn address).",
    inputSchema: {
      type: "object",
      required: ["to"],
      properties: {
        chain: { type: "string", enum: ["evm", "base", "solana"] },
        to: { type: "string" },
        calldata: { type: "string" },
      },
    },
  },
  {
    name: "solguard_cctp_quote",
    route: "/v1/cctp/quote",
    priceUsd: "$0.006",
    description: "Live Circle CCTP V2 Fast vs Standard cross-chain USDC fee quote + canonical bytes32 recipient.",
    inputSchema: {
      type: "object",
      required: ["source", "dest", "amountUsdc"],
      properties: {
        source: { type: "string" },
        dest: { type: "string" },
        amountUsdc: { type: "number" },
        recipient: { type: "string" },
      },
    },
  },
  {
    name: "solguard_spot_median",
    route: "/v1/market/spot-median",
    priceUsd: "$0.005",
    description: "3-venue manipulation-resistant median spot oracle (Coinbase + Kraken + Solana DEX).",
    inputSchema: {
      type: "object",
      required: ["asset"],
      properties: { asset: { type: "string", enum: ["SOL", "BTC", "ETH"] } },
    },
  },
  {
    name: "solguard_prompt_check",
    route: "/v1/security/prompt-check",
    priceUsd: "$0.005",
    description: "Deterministic prompt-injection, secret-exfiltration, and wallet-drain coercion scanner.",
    inputSchema: {
      type: "object",
      required: ["text"],
      properties: { text: { type: "string" } },
    },
  },
  {
    name: "solguard_deps_audit",
    route: "/v1/security/deps",
    priceUsd: "$0.005",
    description: "Live OSV.dev CVE vulnerability check for npm, PyPI, crates.io, Go, Maven, or NuGet packages.",
    inputSchema: {
      type: "object",
      required: ["ecosystem", "name"],
      properties: {
        ecosystem: { type: "string" },
        name: { type: "string" },
        version: { type: "string" },
      },
    },
  },
  {
    name: "solguard_json_repair",
    route: "/v1/json/repair",
    priceUsd: "$0.005",
    description: "Deterministically repairs broken LLM JSON (fences, trailing commas, Python booleans, unclosed braces).",
    inputSchema: {
      type: "object",
      required: ["text"],
      properties: { text: { type: "string" } },
    },
  },
  {
    name: "solguard_web_read",
    route: "/v1/web-read",
    priceUsd: "$0.004",
    description: "SSRF-hardened public URL or raw HTML to clean, token-optimized Markdown.",
    inputSchema: {
      type: "object",
      properties: { url: { type: "string" }, html: { type: "string" } },
    },
  },
  {
    name: "solguard_extract_entities",
    route: "/v1/text/extract-structured",
    priceUsd: "$0.004",
    description: "Sub-ms structured entity extractor for Solana/EVM addresses, URLs, emails, USD amounts, and ISO dates.",
    inputSchema: {
      type: "object",
      required: ["text"],
      properties: { text: { type: "string" } },
    },
  },
];

export async function handleRpcMessage(msg, opts = {}) {
  const apiBase = (opts.apiUrl || process.env.SOLGUARD_API_URL || "https://x402-agent-utility-api.workers.dev").replace(
    /\/$/,
    ""
  );
  const paymentSig = opts.paymentSignature || process.env.SOLGUARD_PAYMENT_SIGNATURE || "";
  const fetchImpl = opts.fetchImpl || globalThis.fetch;

  if (!msg || typeof msg !== "object") return null;
  const { id, method, params } = msg;

  if (method === "initialize") {
    return {
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: "2024-11-05",
        capabilities: { tools: {} },
        serverInfo: { name: "solguard-mcp-bridge", version: "1.0.0" },
      },
    };
  }

  if (method === "notifications/initialized") {
    return null;
  }

  if (method === "tools/list") {
    return {
      jsonrpc: "2.0",
      id,
      result: {
        tools: MCP_TOOLS.map(({ name, description, inputSchema, priceUsd }) => ({
          name,
          description: `[x402 ${priceUsd} USDC] ${description}`,
          inputSchema,
        })),
      },
    };
  }

  if (method === "tools/call") {
    const toolName = params?.name;
    const args = params?.arguments || {};
    const tool = MCP_TOOLS.find((t) => t.name === toolName);
    if (!tool) {
      return {
        jsonrpc: "2.0",
        id,
        error: { code: -32601, message: `Unknown tool: ${toolName}` },
      };
    }

    const headers = { "Content-Type": "application/json" };
    if (paymentSig) headers["PAYMENT-SIGNATURE"] = paymentSig;

    const res = await fetchImpl(`${apiBase}${tool.route}`, {
      method: "POST",
      headers,
      body: JSON.stringify(args),
    });
    const text = await res.text();
    const paymentRequired = res.headers.get("PAYMENT-REQUIRED");

    return {
      jsonrpc: "2.0",
      id,
      result: {
        isError: !res.ok,
        content: [
          {
            type: "text",
            text:
              res.status === 402
                ? JSON.stringify(
                    {
                      status: 402,
                      payment_required_header: paymentRequired,
                      instructions:
                        "Set SOLGUARD_PAYMENT_SIGNATURE with a signed x402 v2 payment (Solana USDC/USDT or Base USDC) and retry.",
                      requirement: JSON.parse(text),
                    },
                    null,
                    2
                  )
                : text,
          },
        ],
      },
    };
  }

  return {
    jsonrpc: "2.0",
    id,
    error: { code: -32601, message: `Method not found: ${method}` },
  };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on("line", async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const msg = JSON.parse(trimmed);
      const reply = await handleRpcMessage(msg);
      if (reply) process.stdout.write(JSON.stringify(reply) + "\n");
    } catch (err) {
      process.stdout.write(
        JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: err.message } }) + "\n"
      );
    }
  });
}
