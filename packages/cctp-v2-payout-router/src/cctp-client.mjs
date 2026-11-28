/**
 * CircleFlow — Live Circle CCTP V2 Iris API Client & Multichain USDC Payout Engine.
 *
 * Uses official Circle CCTP V2 public endpoints (zero API key required):
 *   - GET /v2/burn/USDC/fees/{sourceDomain}/{destDomain}
 *   - GET /v2/fastBurn/USDC/allowance
 *   - GET /v2/messages/{sourceDomain}?transactionHash={txHash}
 *   - GET /v2/publicKeys
 *
 * Supports EVM (20-byte -> bytes32 left-padded) and Solana (Base58 32-byte -> bytes32)
 * destination encoding plus CCTP V2 destination Hook metadata encoding.
 */

import crypto from "node:crypto";

export const IRIS_HOSTS = {
  mainnet: "https://iris-api.circle.com",
  testnet: "https://iris-api-sandbox.circle.com",
};

/** Official Circle CCTP V2 Domain IDs */
export const CCTP_DOMAINS = {
  ethereum: {
    id: 0,
    name: "Ethereum",
    kind: "evm",
    fastSource: true,
    usdc: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
    estFastSecs: 18,
    estStandardSecs: 960,
  },
  avalanche: {
    id: 1,
    name: "Avalanche",
    kind: "evm",
    fastSource: false,
    usdc: "0xB97EF9Ef8734C71904D8002F8b6Bc66Dd9c48a6E",
    estFastSecs: 8,
    estStandardSecs: 15,
  },
  optimism: {
    id: 2,
    name: "OP Mainnet",
    kind: "evm",
    fastSource: true,
    usdc: "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85",
    estFastSecs: 14,
    estStandardSecs: 960,
  },
  arbitrum: {
    id: 3,
    name: "Arbitrum",
    kind: "evm",
    fastSource: true,
    usdc: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831",
    estFastSecs: 14,
    estStandardSecs: 960,
  },
  solana: {
    id: 5,
    name: "Solana",
    kind: "solana",
    fastSource: true,
    usdc: "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
    estFastSecs: 10,
    estStandardSecs: 25,
  },
  base: {
    id: 6,
    name: "Base",
    kind: "evm",
    fastSource: true,
    usdc: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
    estFastSecs: 14,
    estStandardSecs: 960,
  },
  polygon: {
    id: 7,
    name: "Polygon PoS",
    kind: "evm",
    fastSource: false,
    usdc: "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359",
    estFastSecs: 12,
    estStandardSecs: 30,
  },
};

const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

export function decodeBase58To32Bytes(addr) {
  let num = 0n;
  for (const ch of addr) {
    const idx = BASE58_ALPHABET.indexOf(ch);
    if (idx === -1) throw new Error(`Invalid Base58 character '${ch}' in Solana address`);
    num = num * 58n + BigInt(idx);
  }
  const bytes = [];
  while (num > 0n) {
    bytes.push(Number(num & 0xffn));
    num >>= 8n;
  }
  bytes.reverse();
  let leadingZeros = 0;
  for (const ch of addr) {
    if (ch === "1") leadingZeros++;
    else break;
  }
  const out = new Uint8Array(leadingZeros + bytes.length);
  out.set(bytes, leadingZeros);
  if (out.length !== 32) {
    throw new Error(`Expected 32-byte Solana pubkey, got ${out.length} bytes`);
  }
  return out;
}

/**
 * Convert an EVM (20-byte 0x...) or Solana (32-byte Base58) address to CCTP V2 bytes32 hex.
 */
export function encodeRecipientBytes32(address, chainKey) {
  const clean = String(address || "").trim();
  const domain = CCTP_DOMAINS[String(chainKey || "").toLowerCase()];
  if (!domain) throw new Error(`Unsupported CCTP chain: ${chainKey}`);

  if (domain.kind === "evm") {
    if (!/^0x[a-fA-F0-9]{40}$/.test(clean)) {
      throw new Error(`Invalid EVM recipient address: ${clean}`);
    }
    return "0x" + clean.slice(2).toLowerCase().padStart(64, "0");
  }

  const raw = decodeBase58To32Bytes(clean);
  return "0x" + Buffer.from(raw).toString("hex");
}

/**
 * Encode deterministic CCTP V2 post-mint Hook metadata (e.g., auto-invoice settlement or x402 credit top-up).
 */
export function encodeCctpV2Hook({ action = "INVOICE_SETTLE", invoiceId, memo = "" }) {
  const payload = JSON.stringify({
    v: 2,
    protocol: "CircleFlow-Hook",
    action,
    invoiceId: String(invoiceId || "INV-000"),
    memo: String(memo).slice(0, 80),
  });
  const hex = "0x" + Buffer.from(payload, "utf8").toString("hex");
  const digest = crypto.createHash("sha256").update(payload).digest("hex");
  return { payload, hookDataHex: hex, hookHash: digest, byteLength: Buffer.byteLength(payload, "utf8") };
}

export async function fetchCctpFees(sourceKey, destKey, { env = "mainnet", fetchImpl = globalThis.fetch } = {}) {
  const src = CCTP_DOMAINS[String(sourceKey).toLowerCase()];
  const dst = CCTP_DOMAINS[String(destKey).toLowerCase()];
  if (!src || !dst) throw new Error(`Invalid route ${sourceKey} -> ${destKey}`);
  if (src.id === dst.id) {
    return {
      source: src,
      dest: dst,
      sameChain: true,
      fastFeeBps: 0,
      standardFeeBps: 0,
      raw: [],
    };
  }
  const host = IRIS_HOSTS[env] || IRIS_HOSTS.mainnet;
  const res = await fetchImpl(`${host}/v2/burn/USDC/fees/${src.id}/${dst.id}`, {
    headers: { Accept: "application/json" },
  });
  if (!res.ok) throw new Error(`Circle Iris fees HTTP ${res.status}`);
  const raw = await res.json();
  const fastEntry = raw.find((r) => Number(r.finalityThreshold) <= 1000);
  const stdEntry = raw.find((r) => Number(r.finalityThreshold) >= 2000);
  return {
    source: src,
    dest: dst,
    sameChain: false,
    fastFeeBps: fastEntry ? Number(fastEntry.minimumFee) : null,
    standardFeeBps: stdEntry ? Number(stdEntry.minimumFee) : 0,
    raw,
  };
}

export async function fetchFastBurnAllowance({ env = "mainnet", fetchImpl = globalThis.fetch } = {}) {
  const host = IRIS_HOSTS[env] || IRIS_HOSTS.mainnet;
  const res = await fetchImpl(`${host}/v2/fastBurn/USDC/allowance`, {
    headers: { Accept: "application/json" },
  });
  if (!res.ok) throw new Error(`Circle Iris allowance HTTP ${res.status}`);
  return res.json();
}

export async function fetchIrisPublicKeys({ env = "mainnet", fetchImpl = globalThis.fetch } = {}) {
  const host = IRIS_HOSTS[env] || IRIS_HOSTS.mainnet;
  const res = await fetchImpl(`${host}/v2/publicKeys`, {
    headers: { Accept: "application/json" },
  });
  if (!res.ok) throw new Error(`Circle Iris publicKeys HTTP ${res.status}`);
  return res.json();
}

export async function fetchMessageAttestation(sourceDomainId, txHash, { env = "mainnet", fetchImpl = globalThis.fetch } = {}) {
  const host = IRIS_HOSTS[env] || IRIS_HOSTS.mainnet;
  const url = `${host}/v2/messages/${encodeURIComponent(sourceDomainId)}?transactionHash=${encodeURIComponent(txHash)}`;
  const res = await fetchImpl(url, { headers: { Accept: "application/json" } });
  if (!res.ok) throw new Error(`Circle Iris messages HTTP ${res.status}`);
  return res.json();
}

/**
 * Quote a USDC transfer comparing CCTP V2 Fast Transfer (minFinalityThreshold=1000)
 * vs Standard Transfer (minFinalityThreshold=2000).
 */
export async function quoteCctpTransfer(
  { source = "solana", dest = "base", amountUsdc = 100, env = "mainnet" },
  fetchImpl = globalThis.fetch
) {
  const amount = Number(amountUsdc);
  if (!Number.isFinite(amount) || amount <= 0) {
    throw new Error("amountUsdc must be a positive number");
  }
  const [feeInfo, allowance] = await Promise.all([
    fetchCctpFees(source, dest, { env, fetchImpl }),
    fetchFastBurnAllowance({ env, fetchImpl }).catch(() => ({ allowance: null, lastUpdated: null })),
  ]);

  const fastFeeBps = feeInfo.fastFeeBps ?? 1;
  const stdFeeBps = feeInfo.standardFeeBps ?? 0;
  const fastFeeUsdc = Number(((amount * fastFeeBps) / 10_000).toFixed(6));
  const stdFeeUsdc = Number(((amount * stdFeeBps) / 10_000).toFixed(6));

  return {
    protocol: "Circle CCTP V2",
    environment: env,
    source: { key: source, domainId: feeInfo.source.id, name: feeInfo.source.name, usdc: feeInfo.source.usdc },
    dest: { key: dest, domainId: feeInfo.dest.id, name: feeInfo.dest.name, usdc: feeInfo.dest.usdc },
    amountUsdc: amount,
    amountAtomic: Math.round(amount * 1_000_000).toString(),
    fastBurnAllowanceUsdc: allowance.allowance ?? null,
    allowanceLastUpdated: allowance.lastUpdated ?? null,
    modes: {
      fast: {
        minFinalityThreshold: 1000,
        feeBps: fastFeeBps,
        feeUsdc: fastFeeUsdc,
        netReceivedUsdc: Number((amount - fastFeeUsdc).toFixed(6)),
        estSeconds: feeInfo.sameChain ? 1 : feeInfo.source.estFastSecs,
        eligible: feeInfo.sameChain || (allowance.allowance === null ? true : amount <= Number(allowance.allowance)),
      },
      standard: {
        minFinalityThreshold: 2000,
        feeBps: stdFeeBps,
        feeUsdc: stdFeeUsdc,
        netReceivedUsdc: Number((amount - stdFeeUsdc).toFixed(6)),
        estSeconds: feeInfo.sameChain ? 1 : feeInfo.source.estStandardSecs,
        eligible: true,
      },
    },
  };
}

/**
 * Build a verified multichain batch payout plan from one source treasury chain
 * to multiple recipients across Solana, Base, Arbitrum, Optimism, and Ethereum.
 */
export async function buildBatchPayoutPlan(
  { sourceChain = "solana", mode = "fast", recipients = [], env = "mainnet" },
  fetchImpl = globalThis.fetch
) {
  if (!Array.isArray(recipients) || recipients.length === 0) {
    throw new Error("recipients array must contain at least one payout entry");
  }
  const legs = [];
  let totalGross = 0;
  let totalFees = 0;

  for (let i = 0; i < recipients.length; i++) {
    const r = recipients[i];
    const q = await quoteCctpTransfer(
      { source: sourceChain, dest: r.chain, amountUsdc: r.amountUsdc, env },
      fetchImpl
    );
    const chosen = mode === "standard" ? q.modes.standard : q.modes.fast;
    const recipientBytes32 = encodeRecipientBytes32(r.address, r.chain);
    const hook = encodeCctpV2Hook({
      action: r.hookAction || "INVOICE_SETTLE",
      invoiceId: r.invoiceId || `PAYOUT-${i + 1}`,
      memo: r.label || "",
    });
    totalGross += q.amountUsdc;
    totalFees += chosen.feeUsdc;
    legs.push({
      index: i + 1,
      label: r.label || `Recipient #${i + 1}`,
      sourceDomain: q.source.domainId,
      destDomain: q.dest.domainId,
      destChain: q.dest.name,
      recipient: r.address,
      recipientBytes32,
      grossUsdc: q.amountUsdc,
      feeUsdc: chosen.feeUsdc,
      netUsdc: chosen.netReceivedUsdc,
      minFinalityThreshold: chosen.minFinalityThreshold,
      estSeconds: chosen.estSeconds,
      hookHash: hook.hookHash,
      hookDataHex: hook.hookDataHex,
    });
  }

  return {
    planId: `cf_${crypto.randomBytes(6).toString("hex")}`,
    createdAt: new Date().toISOString(),
    sourceChain,
    mode,
    legCount: legs.length,
    totalGrossUsdc: Number(totalGross.toFixed(6)),
    totalFeesUsdc: Number(totalFees.toFixed(6)),
    totalNetUsdc: Number((totalGross - totalFees).toFixed(6)),
    legs,
  };
}

// CLI probe mode: `npm run probe`
if (import.meta.url === `file://${process.argv[1]}`) {
  const quote = await quoteCctpTransfer({ source: "solana", dest: "base", amountUsdc: 500 });
  console.log(JSON.stringify(quote, null, 2));
}
