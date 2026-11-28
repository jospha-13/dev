import fs from "node:fs";
import path from "node:path";

const root = path.dirname(new URL(import.meta.url).pathname);
const toolsSrc = fs.readFileSync(path.join(root, "tools.js"), "utf8");
const workerSrc = fs.readFileSync(path.join(root, "worker.js"), "utf8");

// Strip ES module exports from tools.js so everything cleanly lives in one file
const inlinedTools = toolsSrc.replace(/^export\s+(async\s+)?function\s+/gm, "$1function ");

// Replace relative import in worker.js and embed default public receive-only addresses for 1-click Cloudflare Dashboard paste
const cleanedWorker = workerSrc
  .replace(/import\s*\{[\s\S]*?\}\s*from\s*["']\.\/tools\.js["'];\s*/, "")
  .replace(
    'solanaPayTo: env.SOLANA_WALLET_ADDRESS || "",',
    'solanaPayTo: env.SOLANA_WALLET_ADDRESS || "7E1wB862XAQSTx6NFeJzAFCoUrz4Bb8NrenB5w45JqoY",'
  )
  .replace(
    'payTo: env.USDC_WALLET_ADDRESS || "0x0000000000000000000000000000000000000000",',
    'payTo: env.USDC_WALLET_ADDRESS || "0x4269b4AF231dF30d27e942b64eeB09E323D71930",'
  );

const banner = `// SolGuard x402 v2 Tri-Asset Standalone Worker (Solana USDC + Solana USDT + Base USDC)
// Built: ${new Date().toISOString()}
// Safe: Receive-only public wallet addresses only. Zero private keys.
// Ready to paste directly into Cloudflare Workers Dashboard OR deploy via wrangler.

`;

fs.mkdirSync(path.join(root, "dist"), { recursive: true });
const outPath = path.join(root, "dist", "worker_standalone.js");
fs.writeFileSync(outPath, banner + inlinedTools + "\n\n" + cleanedWorker, "utf8");
console.log(`Built ${outPath} (${fs.statSync(outPath).size} bytes)`);
