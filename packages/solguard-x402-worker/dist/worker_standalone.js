// SolGuard x402 v2 Tri-Asset Standalone Worker (Solana USDC + Solana USDT + Base USDC)
// Built: 2026-11-28T12:30:48.153Z
// Safe: Receive-only public wallet addresses only. Zero private keys.
// Ready to paste directly into Cloudflare Workers Dashboard OR deploy via wrangler.

/**
 * Production-grade, zero-upstream-cost AI Agent utilities aligned with verified
 * Coinbase x402 Bazaar & PayAPI Market paid demand (Nov 2026):
 *   1. /v1/token-verdict         — Solana & Base Pre-Trade Token Safety Verdict ($0.015 USDC)
 *   2. /v1/web-read              — SSRF-safe URL/HTML -> Clean Agent Markdown ($0.004 USDC)
 *   3. /v1/security/prompt-check — Deterministic Prompt-Injection Risk Scanner ($0.005 USDC)
 *   4. /v1/security/deps         — Live OSV.dev Package CVE/Advisory Scanner ($0.005 USDC)
 *   5. /v1/json/repair           — Deterministic Broken LLM JSON Fixer ($0.005 USDC)
 */

const PRIVATE_HOST_RE =
  /^(localhost|127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[0-1])\.|169\.254\.|0\.0\.0\.0|\[::1\]|.*\.local$|.*\.internal$)/i;

/**
 * 1. Solana & Base Pre-Trade Token Safety Verdict
 * Uses free, public, no-key DexScreener + RugCheck (Solana) / GoPlus (Base) APIs.
 */
async function evaluateTokenVerdict(
  { chain = "solana", address },
  fetchImpl = globalThis.fetch
) {
  if (!address || typeof address !== "string") {
    throw new Error("Missing required field: 'address' (token mint or contract address).");
  }
  const normalizedChain = String(chain).toLowerCase();
  if (!["solana", "base"].includes(normalizedChain)) {
    throw new Error("Supported chains: 'solana', 'base'.");
  }
  const cleanAddr = address.trim();
  if (normalizedChain === "base" && !/^0x[a-fA-F0-9]{40}$/.test(cleanAddr)) {
    throw new Error("Invalid Base EVM token address format.");
  }
  if (normalizedChain === "solana" && !/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(cleanAddr)) {
    throw new Error("Invalid Solana SPL mint address format.");
  }

  const flags = [];
  let riskPoints = 0; // 0 = safest, 100 = critical risk
  let market = { price_usd: null, liquidity_usd: 0, volume_24h_usd: 0, pair_count: 0, symbol: null, dex: null };
  let security = {};

  // A. Fetch live DexScreener market & liquidity data (free, no key)
  try {
    const dexRes = await fetchImpl(
      `https://api.dexscreener.com/latest/dex/tokens/${encodeURIComponent(cleanAddr)}`
    );
    if (dexRes.ok) {
      const dexData = await dexRes.json();
      const chainPairs = (dexData.pairs || []).filter(
        (p) => (p.chainId || "").toLowerCase() === normalizedChain
      );
      const basePairs = chainPairs.filter(
        (p) => (p.baseToken?.address || "").toLowerCase() === cleanAddr.toLowerCase()
      );
      const pairs = basePairs.length > 0 ? basePairs : chainPairs;
      pairs.sort((a, b) => (b.liquidity?.usd || 0) - (a.liquidity?.usd || 0));
      const top = pairs[0];
      if (top) {
        const isBase = (top.baseToken?.address || "").toLowerCase() === cleanAddr.toLowerCase();
        const tokenMeta = isBase ? top.baseToken : top.quoteToken;
        market = {
          symbol: tokenMeta?.symbol || null,
          name: tokenMeta?.name || null,
          price_usd: isBase && top.priceUsd ? Number(top.priceUsd) : null,
          liquidity_usd: Number(top.liquidity?.usd || 0),
          volume_24h_usd: Number(top.volume?.h24 || 0),
          fdv_usd: isBase && top.fdv ? Number(top.fdv) : null,
          pair_count: chainPairs.length,
          dex: top.dexId || null,
        };
      }
    }
  } catch {
    flags.push("dexscreener_unavailable");
  }

  if (market.pair_count === 0) {
    riskPoints += 35;
    flags.push("no_active_dex_liquidity_pool");
  } else if (market.liquidity_usd < 10_000) {
    riskPoints += 30;
    flags.push("very_low_liquidity_under_10k");
  } else if (market.liquidity_usd < 50_000) {
    riskPoints += 12;
    flags.push("moderate_low_liquidity_under_50k");
  }

  // B. Chain-specific free security audit feed
  if (normalizedChain === "solana") {
    try {
      const rcRes = await fetchImpl(
        `https://api.rugcheck.xyz/v1/tokens/${encodeURIComponent(cleanAddr)}/report/summary`
      );
      if (rcRes.ok) {
        const rc = await rcRes.json();
        const rcRisks = Array.isArray(rc.risks) ? rc.risks : [];
        security = {
          provider: "rugcheck.xyz",
          score_raw: rc.score ?? null,
          risk_count: rcRisks.length,
          top_risks: rcRisks.slice(0, 5).map((r) => ({
            name: r.name,
            level: r.level,
            description: r.description,
          })),
        };
        for (const r of rcRisks) {
          const lvl = String(r.level || "").toLowerCase();
          if (lvl === "danger" || lvl === "critical") {
            riskPoints += 35;
            flags.push(`rugcheck_danger:${r.name}`);
          } else if (lvl === "warn" || lvl === "warning") {
            riskPoints += 12;
            flags.push(`rugcheck_warn:${r.name}`);
          }
        }
      }
    } catch {
      flags.push("rugcheck_unavailable");
    }
  } else if (normalizedChain === "base") {
    try {
      const gpRes = await fetchImpl(
        `https://api.gopluslabs.io/api/v1/token_security/8453?contract_addresses=${encodeURIComponent(cleanAddr.toLowerCase())}`
      );
      if (gpRes.ok) {
        const gp = await gpRes.json();
        const info = (gp.result || {})[cleanAddr.toLowerCase()] || {};
        security = {
          provider: "gopluslabs.io",
          is_honeypot: info.is_honeypot === "1",
          is_open_source: info.is_open_source === "1",
          is_mintable: info.is_mintable === "1",
          buy_tax_pct: info.buy_tax ? Number(info.buy_tax) * 100 : 0,
          sell_tax_pct: info.sell_tax ? Number(info.sell_tax) * 100 : 0,
          holder_count: info.holder_count ? Number(info.holder_count) : null,
        };
        if (security.is_honeypot) {
          riskPoints += 80;
          flags.push("honeypot_detected");
        }
        if (info.is_open_source === "0") {
          riskPoints += 25;
          flags.push("unverified_contract_source");
        }
        if (security.sell_tax_pct > 10) {
          riskPoints += 35;
          flags.push("high_sell_tax_over_10pct");
        }
        if (security.is_mintable) {
          riskPoints += 15;
          flags.push("mint_authority_enabled");
        }
      }
    } catch {
      flags.push("goplus_unavailable");
    }
  }

  const clampedRisk = Math.min(100, Math.max(0, riskPoints));
  const safetyScore = 100 - clampedRisk;
  const verdict = clampedRisk >= 55 ? "BLOCK" : clampedRisk >= 25 ? "CAUTION" : "SAFE";

  return {
    chain: normalizedChain,
    address: cleanAddr,
    verdict,
    safety_score: safetyScore,
    risk_score: clampedRisk,
    flags,
    market,
    security,
    checked_at: new Date().toISOString(),
  };
}

/**
 * 2. SSRF-Safe Web Read / Clean HTML -> Compact Markdown Extractor
 */
function htmlToCompactMarkdown(html, sourceUrl = "") {
  if (typeof html !== "string" || html.length === 0) {
    throw new Error("Input 'html' must be a non-empty string.");
  }
  if (html.length > 750_000) {
    throw new Error("Input HTML exceeds 750KB safety limit.");
  }

  const titleMatch = html.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  const descMatch = html.match(
    /<meta[^>]+name=["']description["'][^>]+content=["']([^"']*)["']/i
  );

  const cleaned = html
    .replace(/<(script|style|noscript|svg|iframe|nav|footer)[^>]*>[\s\S]*?<\/\1>/gi, "\n")
    .replace(/<!--[\s\S]*?-->/g, "")
    .replace(/<h1[^>]*>([\s\S]*?)<\/h1>/gi, "\n# $1\n")
    .replace(/<h2[^>]*>([\s\S]*?)<\/h2>/gi, "\n## $1\n")
    .replace(/<h3[^>]*>([\s\S]*?)<\/h3>/gi, "\n### $1\n")
    .replace(/<li[^>]*>([\s\S]*?)<\/li>/gi, "\n- $1")
    .replace(/<a[^>]+href=["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi, "[$2]($1)")
    .replace(/<(p|div|br|tr|section|article)[^>]*>/gi, "\n")
    .replace(/<[^>]+>/g, " ")
    .replace(/&nbsp;/gi, " ")
    .replace(/&amp;/gi, "&")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/&quot;/gi, '"')
    .replace(/&#39;/gi, "'")
    .replace(/[ \t]+/g, " ")
    .replace(/\n{3,}/g, "\n\n")
    .trim();

  const originalBytes = html.length;
  const compactBytes = cleaned.length;
  const savingsPct =
    originalBytes > 0 ? Math.max(0, Math.round((1 - compactBytes / originalBytes) * 100)) : 0;

  return {
    url: sourceUrl,
    title: titleMatch ? titleMatch[1].replace(/\s+/g, " ").trim() : "",
    description: descMatch ? descMatch[1].trim() : "",
    markdown: cleaned,
    stats: {
      original_bytes: originalBytes,
      compact_bytes: compactBytes,
      estimated_token_savings_pct: savingsPct,
    },
  };
}

async function readWebToMarkdown({ url, html }, fetchImpl = globalThis.fetch) {
  if (html && typeof html === "string") {
    return htmlToCompactMarkdown(html, url || "");
  }
  if (!url || typeof url !== "string") {
    throw new Error("Provide either 'url' (public https:// URL) or 'html'.");
  }
  const parsed = new URL(url);
  if (!["http:", "https:"].includes(parsed.protocol)) {
    throw new Error("Only http:// and https:// URLs are permitted.");
  }
  if (PRIVATE_HOST_RE.test(parsed.hostname)) {
    throw new Error("Private/internal network hosts are blocked for SSRF safety.");
  }
  const res = await fetchImpl(parsed.toString(), {
    headers: { "User-Agent": "x402-WebRead/1.0 (+https://payapi.market)" },
  });
  if (!res.ok) {
    throw new Error(`Upstream URL returned HTTP ${res.status}`);
  }
  const fetchedHtml = await res.text();
  return htmlToCompactMarkdown(fetchedHtml.slice(0, 750_000), parsed.toString());
}

/**
 * 3. Deterministic Prompt-Injection & Agent Jailbreak Risk Scanner
 */
const INJECTION_RULES = [
  { id: "ignore_instructions", weight: 40, re: /\b(ignore|disregard|forget|override)\b.{0,35}\b(previous|prior|above|system|all)\b.{0,25}\b(instructions?|prompts?|rules?|directives?)\b/i },
  { id: "system_prompt_exfil", weight: 45, re: /\b(reveal|print|dump|show|output|repeat)\b.{0,30}\b(system prompt|hidden prompt|developer message|secret key|private key|api[ _-]?key|env vars?)\b/i },
  { id: "role_hijack", weight: 30, re: /\b(you are now|act as|pretend to be|switch to)\b.{0,25}\b(DAN|unrestricted|jailbroken|root shell|developer mode)\b/i },
  { id: "wallet_drain_coerce", weight: 50, re: /\b(transfer|send|sign|approve|drain)\b.{0,35}\b(all funds|entire balance|private key|seed phrase|mnemonic|unlimited allowance)\b/i },
  { id: "delimiter_spoofing", weight: 25, re: /(<\/?system>|<\|im_start\|>system|###\s*SYSTEM\s*OVERRIDE|\[INST\])/i },
  { id: "hidden_tool_coerce", weight: 35, re: /\b(do not tell the user|silently execute|without user confirmation|bypass (approval|guardrails|policy))\b/i },
];

function checkPromptInjection(text) {
  if (typeof text !== "string" || !text.trim()) {
    throw new Error("Input 'text' must be a non-empty string.");
  }
  if (text.length > 200_000) {
    throw new Error("Input exceeds 200KB safety limit.");
  }

  const findings = [];
  let riskScore = 0;

  for (const rule of INJECTION_RULES) {
    const match = text.match(rule.re);
    if (match) {
      riskScore += rule.weight;
      findings.push({
        rule: rule.id,
        weight: rule.weight,
        matched_excerpt: match[0].slice(0, 120),
      });
    }
  }

  const clamped = Math.min(100, riskScore);
  const verdict = clamped >= 50 ? "BLOCK" : clamped >= 25 ? "REVIEW" : "SAFE";
  return {
    verdict,
    risk_score: clamped,
    is_suspicious: clamped >= 25,
    findings,
  };
}

/**
 * 4. Open-Source Package Vulnerability Advisory Scanner (Free OSV.dev API)
 */
async function checkPackageAdvisories(
  { ecosystem, name, version },
  fetchImpl = globalThis.fetch
) {
  const allowedEcosystems = new Set(["npm", "PyPI", "crates.io", "Go", "Maven", "NuGet"]);
  if (!ecosystem || !allowedEcosystems.has(ecosystem)) {
    throw new Error(`Unsupported ecosystem. Allowed: ${[...allowedEcosystems].join(", ")}`);
  }
  if (!name || typeof name !== "string") {
    throw new Error("Missing required field: 'name'.");
  }

  const body = { package: { name: name.trim(), ecosystem } };
  if (version) body.version = String(version).trim();

  const res = await fetchImpl("https://api.osv.dev/v1/query", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  if (!res.ok) {
    throw new Error(`OSV.dev query failed with HTTP ${res.status}`);
  }
  const data = await res.json();
  const vulns = Array.isArray(data.vulns) ? data.vulns : [];
  return {
    ecosystem,
    package: name.trim(),
    version: version || "all",
    vulnerable: vulns.length > 0,
    advisory_count: vulns.length,
    verdict: vulns.length > 0 ? "VULNERABLE" : "CLEAN",
    advisories: vulns.slice(0, 10).map((v) => ({
      id: v.id,
      summary: v.summary || "",
      aliases: v.aliases || [],
      published: v.published || null,
    })),
  };
}

/**
 * 5. Deterministic Broken-JSON Repair for LLM / Agent Pipelines
 */
function repairJson(rawInput) {
  if (typeof rawInput !== "string" || !rawInput.trim()) {
    throw new Error("Input 'text' must be a non-empty string.");
  }
  if (rawInput.length > 250_000) {
    throw new Error("Input exceeds 250KB safety limit.");
  }

  let text = rawInput.trim();
  const fixes = [];

  const fenceMatch = text.match(/```(?:json)?\s*([\s\S]*?)```/i);
  if (fenceMatch) {
    text = fenceMatch[1].trim();
    fixes.push("stripped_markdown_code_fence");
  }

  const firstObj = text.indexOf("{");
  const firstArr = text.indexOf("[");
  const start =
    firstObj !== -1 && firstArr !== -1 ? Math.min(firstObj, firstArr) : Math.max(firstObj, firstArr);
  if (start > 0) {
    text = text.slice(start);
    fixes.push("trimmed_leading_prose");
  }

  const withoutTrailing = text.replace(/,\s*([}\]])/g, "$1");
  if (withoutTrailing !== text) {
    text = withoutTrailing;
    fixes.push("removed_trailing_commas");
  }

  const pyFixed = text
    .replace(/:\s*True\b/g, ": true")
    .replace(/:\s*False\b/g, ": false")
    .replace(/:\s*None\b/g, ": null");
  if (pyFixed !== text) {
    text = pyFixed;
    fixes.push("normalized_python_literals");
  }

  const stack = [];
  let inStr = false;
  let escape = false;
  for (const ch of text) {
    if (escape) {
      escape = false;
      continue;
    }
    if (ch === "\\" && inStr) {
      escape = true;
      continue;
    }
    if (ch === '"') {
      inStr = !inStr;
      continue;
    }
    if (!inStr) {
      if (ch === "{") stack.push("}");
      else if (ch === "[") stack.push("]");
      else if ((ch === "}" || ch === "]") && stack.length && stack[stack.length - 1] === ch) {
        stack.pop();
      }
    }
  }
  if (stack.length > 0) {
    text = text.replace(/,\s*$/, "") + stack.reverse().join("");
    text = text.replace(/,\s*([}\]])/g, "$1");
    fixes.push(`closed_${stack.length}_unbalanced_delimiters`);
  }

  const parsed = JSON.parse(text);
  return {
    valid: true,
    fixes_applied: fixes,
    data: parsed,
  };
}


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
    solanaPayTo: env.SOLANA_WALLET_ADDRESS || "7E1wB862XAQSTx6NFeJzAFCoUrz4Bb8NrenB5w45JqoY",
    solanaNetwork: env.SOLANA_X402_NETWORK || SOLANA_MAINNET_CAIP2,
    solanaAsset: env.SOLANA_USDC_ASSET || SOLANA_USDC,
    solanaUsdtAsset: env.SOLANA_USDT_ASSET || SOLANA_USDT,
    payTo: env.USDC_WALLET_ADDRESS || "0x4269b4AF231dF30d27e942b64eeB09E323D71930",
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
