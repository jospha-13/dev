# SolGuard MCP Bridge (`solguard-mcp-bridge`)

Zero-dependency **Model Context Protocol (MCP)** stdio server connecting Claude Desktop, Cursor, Windsurf, Cline, and autonomous AI agents directly to all **10 `SolGuard x402 v2.0` paid endpoints** (Solana USDC, Solana USDT, and Base USDC).

## Quick Configuration (Claude Desktop / Cursor `mcp.json`)

```json
{
  "mcpServers": {
    "solguard-x402": {
      "command": "node",
      "args": ["./packages/solguard-mcp-bridge/bin/solguard-mcp.mjs"],
      "env": {
        "SOLGUARD_API_URL": "https://x402-agent-utility-api.<your-subdomain>.workers.dev"
      }
    }
  }
}
```

## Run Tests
```bash
npm test
```
