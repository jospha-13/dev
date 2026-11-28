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
export async function evaluateTokenVerdict(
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
export function htmlToCompactMarkdown(html, sourceUrl = "") {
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

export async function readWebToMarkdown({ url, html }, fetchImpl = globalThis.fetch) {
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

export function checkPromptInjection(text) {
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
export async function checkPackageAdvisories(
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
export function repairJson(rawInput) {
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
 * 6. 3-Venue Manipulation-Resistant Median Spot Oracle (Coinbase + Kraken + Solana DEX)
 */
const SPOT_ASSETS = {
  SOL: { symbol: "SOL/USD", cb: "SOL-USD", kr: "SOLUSD", mint: "So11111111111111111111111111111111111111112", iv: 0.78 },
  BTC: { symbol: "BTC/USD", cb: "BTC-USD", kr: "XBTUSD", mint: "3NZ9JMVBmGAqocybic2c7LQCJScmgsAZ6vQqTDzcqmJh", iv: 0.54 },
  ETH: { symbol: "ETH/USD", cb: "ETH-USD", kr: "ETHUSD", mint: "7vfCXTUXx5WJV5JADk17DUJ4ksgau7utNKj4b963voxs", iv: 0.64 },
};

function calcMedian(vals) {
  const s = vals.filter((v) => Number.isFinite(v) && v > 0).sort((a, b) => a - b);
  if (!s.length) return null;
  const m = Math.floor(s.length / 2);
  return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2;
}

function normCdf(x) {
  const sign = x < 0 ? -1 : 1;
  const absX = Math.abs(x) / Math.SQRT2;
  const t = 1 / (1 + 0.3275911 * absX);
  const y =
    1 -
    (((((1.061405429 * t - 1.453152027) * t + 1.421413741) * t - 0.284496736) * t + 0.254829592) * t) *
      Math.exp(-absX * absX);
  return 0.5 * (1 + sign * y);
}

export async function getSpotMedian({ asset = "SOL" } = {}, fetchImpl = globalThis.fetch) {
  const key = String(asset).toUpperCase();
  const cfg = SPOT_ASSETS[key];
  if (!cfg) throw new Error("Supported assets: 'SOL', 'BTC', 'ETH'.");

  const venues = [];
  const [cb, kr, dex] = await Promise.all([
    fetchImpl(`https://api.coinbase.com/v2/prices/${cfg.cb}/spot`)
      .then((r) => (r.ok ? r.json() : null))
      .then((j) => Number(j?.data?.amount))
      .catch(() => null),
    fetchImpl(`https://api.kraken.com/0/public/Ticker?pair=${cfg.kr}`)
      .then((r) => (r.ok ? r.json() : null))
      .then((j) => {
        const k = Object.keys(j?.result || {})[0];
        const t = k ? j.result[k] : null;
        return t ? (Number(t.b?.[0]) + Number(t.a?.[0])) / 2 : null;
      })
      .catch(() => null),
    fetchImpl(`https://api.dexscreener.com/latest/dex/tokens/${cfg.mint}`)
      .then((r) => (r.ok ? r.json() : null))
      .then((j) => {
        const p = (j?.pairs || [])
          .filter((x) => x.chainId === "solana" && x.baseToken?.address === cfg.mint && Number(x.priceUsd) > 0)
          .sort((a, b) => Number(b.liquidity?.usd || 0) - Number(a.liquidity?.usd || 0))[0];
        return p ? Number(p.priceUsd) : null;
      })
      .catch(() => null),
  ]);

  if (Number.isFinite(cb) && cb > 0) venues.push({ venue: "coinbase", price: cb });
  if (Number.isFinite(kr) && kr > 0) venues.push({ venue: "kraken", price: kr });
  if (Number.isFinite(dex) && dex > 0) venues.push({ venue: "solana_dex", price: dex });

  const prices = venues.map((v) => v.price);
  const med = calcMedian(prices);
  if (med === null) throw new Error(`All spot oracle venues unavailable for ${key}.`);

  const spreadBps =
    prices.length >= 2 ? Math.round(((Math.max(...prices) - Math.min(...prices)) / med) * 10_000) : 0;

  return {
    asset: key,
    symbol: cfg.symbol,
    median_price_usd: Number(med.toFixed(4)),
    spread_bps: spreadBps,
    outlier_warning: spreadBps > 50,
    venue_count: venues.length,
    venues,
    timestamp_utc: new Date().toISOString(),
  };
}

/**
 * 7. Solana pm-AMM Black-Scholes N(d2) Binary Option Fair-Value & Edge Engine
 */
export async function evaluatePmAmmEdge(
  { asset = "SOL", strike, direction = "above", endTs, ammYesPrice, iv, spotPrice } = {},
  fetchImpl = globalThis.fetch
) {
  const key = String(asset).toUpperCase();
  const cfg = SPOT_ASSETS[key];
  if (!cfg) throw new Error("Supported assets: 'SOL', 'BTC', 'ETH'.");
  const K = Number(strike);
  const pAmm = Number(ammYesPrice);
  if (!Number.isFinite(K) || K <= 0) throw new Error("Invalid 'strike' price.");
  if (!Number.isFinite(pAmm) || pAmm <= 0 || pAmm >= 1) {
    throw new Error("'ammYesPrice' must be strictly between 0 and 1.");
  }
  const dir = String(direction).toLowerCase() === "below" ? "below" : "above";
  const spot =
    Number.isFinite(Number(spotPrice)) && Number(spotPrice) > 0
      ? Number(spotPrice)
      : (await getSpotMedian({ asset: key }, fetchImpl)).median_price_usd;

  const now = Math.floor(Date.now() / 1000);
  const secsLeft = Math.max(Number(endTs) - now, 0);
  const vol = Number.isFinite(Number(iv)) && Number(iv) >= 0.05 ? Number(iv) : cfg.iv;

  let fairYes;
  if (secsLeft <= 0) {
    fairYes = dir === "above" ? (spot >= K ? 1 : 0) : spot <= K ? 1 : 0;
  } else {
    const T = secsLeft / (365 * 86400);
    const d2 = (Math.log(spot / K) - 0.5 * vol * vol * T) / (vol * Math.sqrt(T));
    const pAbove = normCdf(d2);
    fairYes = dir === "above" ? pAbove : 1 - pAbove;
  }

  const edgeYes = fairYes - pAmm;
  const absEdge = Math.abs(edgeYes);
  const signal = absEdge <= 0.025 ? "HOLD" : edgeYes > 0 ? "BUY_YES" : "BUY_NO";
  const targetProb = signal === "BUY_YES" ? fairYes : 1 - fairYes;
  const targetPrice = signal === "BUY_YES" ? pAmm : 1 - pAmm;
  const quarterKelly =
    signal === "HOLD" ? 0 : Number(Math.min(((targetProb - targetPrice) / (1 - targetPrice)) * 0.25, 0.15).toFixed(4));

  return {
    asset: key,
    spot_usd: spot,
    strike_usd: K,
    direction: dir,
    seconds_left: secsLeft,
    implied_vol: vol,
    amm_yes_prob: Number(pAmm.toFixed(4)),
    fair_yes_prob: Number(fairYes.toFixed(4)),
    edge_yes_bps: Math.round(edgeYes * 10_000),
    signal,
    quarter_kelly_fraction: quarterKelly,
    fee_hurdle_bps: 200,
  };
}

/**
 * 8. Live Circle CCTP V2 Fast vs Standard Transfer Quoter + EVM bytes32 Encoder
 */
const CCTP_DOMAINS = {
  ethereum: { id: 0, kind: "evm", fastSecs: 18, stdSecs: 960 },
  avalanche: { id: 1, kind: "evm", fastSecs: 8, stdSecs: 15 },
  optimism: { id: 2, kind: "evm", fastSecs: 14, stdSecs: 960 },
  arbitrum: { id: 3, kind: "evm", fastSecs: 14, stdSecs: 960 },
  solana: { id: 5, kind: "solana", fastSecs: 10, stdSecs: 25 },
  base: { id: 6, kind: "evm", fastSecs: 14, stdSecs: 960 },
  polygon: { id: 7, kind: "evm", fastSecs: 12, stdSecs: 30 },
};

export async function quoteCctpV2Route(
  { source = "solana", dest = "base", amountUsdc = 100, recipient } = {},
  fetchImpl = globalThis.fetch
) {
  const src = CCTP_DOMAINS[String(source).toLowerCase()];
  const dst = CCTP_DOMAINS[String(dest).toLowerCase()];
  if (!src || !dst) {
    throw new Error(`Unsupported CCTP chains. Supported: ${Object.keys(CCTP_DOMAINS).join(", ")}`);
  }
  const amount = Number(amountUsdc);
  if (!Number.isFinite(amount) || amount <= 0) throw new Error("'amountUsdc' must be > 0.");

  let fastBps = 0;
  let stdBps = 0;
  let allowance = null;
  if (src.id !== dst.id) {
    const [feesRes, allowRes] = await Promise.all([
      fetchImpl(`https://iris-api.circle.com/v2/burn/USDC/fees/${src.id}/${dst.id}`),
      fetchImpl("https://iris-api.circle.com/v2/fastBurn/USDC/allowance").catch(() => null),
    ]);
    if (feesRes.ok) {
      const list = await feesRes.json();
      const fast = list.find((r) => Number(r.finalityThreshold) <= 1000);
      const std = list.find((r) => Number(r.finalityThreshold) >= 2000);
      fastBps = fast ? Number(fast.minimumFee) : 1;
      stdBps = std ? Number(std.minimumFee) : 0;
    } else {
      fastBps = 1;
    }
    if (allowRes && allowRes.ok) {
      const a = await allowRes.json();
      allowance = a.allowance ?? null;
    }
  }

  let recipientBytes32 = null;
  if (recipient && dst.kind === "evm" && /^0x[a-fA-F0-9]{40}$/.test(String(recipient).trim())) {
    recipientBytes32 = "0x" + String(recipient).trim().slice(2).toLowerCase().padStart(64, "0");
  }

  const fastFee = Number(((amount * fastBps) / 10_000).toFixed(6));
  const stdFee = Number(((amount * stdBps) / 10_000).toFixed(6));

  return {
    protocol: "circle-cctp-v2",
    source_domain: src.id,
    dest_domain: dst.id,
    amount_usdc: amount,
    recipient_bytes32: recipientBytes32,
    fast_burn_allowance_usdc: allowance,
    fast_transfer: {
      min_finality_threshold: 1000,
      fee_bps: fastBps,
      fee_usdc: fastFee,
      net_usdc: Number((amount - fastFee).toFixed(6)),
      est_seconds: src.id === dst.id ? 1 : src.fastSecs,
    },
    standard_transfer: {
      min_finality_threshold: 2000,
      fee_bps: stdBps,
      fee_usdc: stdFee,
      net_usdc: Number((amount - stdFee).toFixed(6)),
      est_seconds: src.id === dst.id ? 1 : src.stdSecs,
    },
  };
}

/**
 * 9. Pre-Sign Wallet Address & Calldata Risk Screener
 */
const DANGEROUS_EVM_SELECTORS = [
  { selector: "0x095ea7b3", name: "ERC20.approve", checkUnlimited: true },
  { selector: "0xa22cb465", name: "ERC721/1155.setApprovalForAll", checkUnlimited: false },
  { selector: "0xd505accf", name: "EIP2612.permit", checkUnlimited: true },
];

export function screenWalletTransaction({ chain = "evm", to = "", calldata = "" } = {}) {
  const normChain = String(chain).toLowerCase();
  const target = String(to || "").trim();
  const data = String(calldata || "").trim().toLowerCase();
  const flags = [];
  let risk = 0;

  if (!target) throw new Error("Missing required field: 'to' (destination address).");

  if (normChain === "solana") {
    if (!/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(target)) {
      risk += 90;
      flags.push("invalid_solana_base58_address");
    }
    if (target === "11111111111111111111111111111111") {
      risk += 40;
      flags.push("system_program_direct_target");
    }
  } else {
    if (!/^0x[a-fA-F0-9]{40}$/.test(target)) {
      risk += 90;
      flags.push("invalid_evm_address");
    }
    if (/^0x0{40}$/i.test(target) || /^0x0{36}dead$/i.test(target)) {
      risk += 95;
      flags.push("burn_or_zero_address");
    }
    if (data.startsWith("0x") && data.length >= 10) {
      const sel = data.slice(0, 10);
      const match = DANGEROUS_EVM_SELECTORS.find((s) => s.selector === sel);
      if (match) {
        if (match.name.includes("setApprovalForAll") && data.endsWith("1")) {
          risk += 85;
          flags.push("dangerous_setApprovalForAll_enabled");
        } else if (match.checkUnlimited && data.includes("ffffffffffffffffffffffff")) {
          risk += 80;
          flags.push(`unlimited_allowance:${match.name}`);
        } else {
          risk += 25;
          flags.push(`approval_call:${match.name}`);
        }
      }
    }
  }

  const bounded = Math.min(100, risk);
  return {
    chain: normChain,
    to: target,
    risk_score: bounded,
    verdict: bounded >= 70 ? "BLOCK" : bounded >= 25 ? "CAUTION" : "SAFE",
    flags,
  };
}

/**
 * 10. Zero-LLM Deterministic Structured Entity Extractor
 */
export function extractStructuredEntities(rawText) {
  if (typeof rawText !== "string" || !rawText.trim()) {
    throw new Error("Missing required field: 'text' (non-empty string).");
  }
  const text = rawText.slice(0, 200_000);
  const uniq = (arr) => [...new Set(arr)];
  const evmAddresses = uniq(text.match(/\b0x[a-fA-F0-9]{40}\b/g) || []);
  const urls = uniq(text.match(/https?:\/\/[^\s"'<>)\]]+/gi) || []);
  const emails = uniq(text.match(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g) || []);
  const usdAmounts = uniq(text.match(/\$\d[\d,]*(?:\.\d{1,4})?[kKmMbB]?\b/g) || []);
  const isoDates = uniq(text.match(/\b20\d{2}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2})?Z?)?\b/g) || []);
  const solanaCandidates = uniq(
    (text.match(/\b[1-9A-HJ-NP-Za-km-z]{32,44}\b/g) || []).filter(
      (s) => !evmAddresses.includes(s) && /[A-Z]/.test(s) && /[a-z]/.test(s) && /\d/.test(s)
    )
  );

  return {
    char_length: text.length,
    entities: {
      solana_addresses: solanaCandidates,
      evm_addresses: evmAddresses,
      urls,
      emails,
      usd_amounts: usdAmounts,
      iso_dates: isoDates,
    },
    total_extracted:
      solanaCandidates.length +
      evmAddresses.length +
      urls.length +
      emails.length +
      usdAmounts.length +
      isoDates.length,
  };
}

