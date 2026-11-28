# Hồ Sơ Nộp Bài Sẵn Dùng — Solana Foundation Hackathon: Perps & Prediction Markets ($101,000)

- **Trang nộp bài chính thức:** https://hackathons.solana.com/hackathons/perps-and-prediction-markets
- **Hạn chót:** **05/12/2026**
- **Hạng mục chọn nộp (2 track cùng lúc):**
  1. **Main Track — Solana Foundation (`$100,000`: 1st `$50k`, 2nd `$30k`, 3rd `$20k`)**
  2. **Sponsor Bounty — Spark `$PREDICT` Best Use of `pm-AMM` (`$1,000` + hỗ trợ gọi tới `$25,000` trên Backable)**
- **Ví Solana nhận thưởng (Public Receive-Only):** `7E1wB862XAQSTx6NFeJzAFCoUrz4Bb8NrenB5w45JqoY`

---

## 1. Thông Tin Điền Form Nộp Bài (Copy-Paste)

### Project Name
`PerpPulse`

### One-Line Tagline
`Black-Scholes N(d2) binary option pricing, 3-venue median spot oracle, and 1-tap Solana Devnet execution terminal built natively on Paradigm's pm-AMM.`

### Project Description (Why pm-AMM + Narrative + What Works Today)
> Short-horizon crypto price & perp event markets (e.g., `SOL <= $79 by Friday 08:00 UTC`, `BTC >= $77,600`) are mathematically cash-or-nothing digital options. Order books struggle with fragmented liquidity across strikes, while standard `xy=k` AMMs suffer unbounded Loss-Versus-Rebalancing (LVR) as expiry approaches.
>
> **Why `pm-AMM`:** Paradigm's `pm-AMM` solves this by deriving its invariant directly from Gaussian binary option dynamics (`L_eff = L_0 * sqrt(T - t)`, `P = Phi((y - x) / L_eff)`). **PerpPulse** builds directly on the live Solana `pm-AMM` program (`GV1FMGHRYBjQLaghE5fnGuYCuCcpdt3GD5xEX3TwN16y`) to turn that math into an actionable trading terminal:
>
> 1. **Live Devnet Edge Scanner:** Scans active on-chain `pm-AMM` markets via batched `fetchMarkets()` RPC calls, parses SOL/BTC/ETH strike targets automatically, and compares on-chain `pm-AMM` implied probability against a live **Black-Scholes digital option fair value (`N(d2)`)** powered by a 3-venue median spot oracle (Coinbase + Kraken + Solana On-Chain DEXs via DexScreener).
> 2. **Interactive Volatility & Curve Visualizer:** Traders adjust implied volatility (`σ`) in real time to visualize the mispricing gap on Paradigm's Gaussian curve and compute Quarter-Kelly sizing net of the 2% USDC-leg fee.
> 3. **1-Tap Auto-Funded Execution:** Integrates the `pm-AMM` Devnet Burner Wallet Kit (`1,000 mUSDC` auto-funded via faucet) with exact accrued-reserve `quoteSwap()` quotes and 1% slippage protection (`minOutput`), settling real swaps on Solana Devnet with instant Solscan links.
> 4. **Verifiable Multi-Venue Oracle Resolver (`scripts/perppulse-resolver.cjs`):** Seeds rolling SOL/BTC/ETH markets and deterministically resolves expired markets with SHA-256 settlement proofs.

---

## 2. Kịch Bản Quay Video Demo 60–90 Giây (Dễ Làm Nhất, Ăn Điểm Giám Khảo)
1. **0:00–0:15 (Hook & Live Edge):** Mở web `PerpPulse` — chỉ ngay bảng Live Devnet Edge Scanner đang đọc 18 thị trường crypto thật trên Solana Devnet, nhấn vào kèo lệch giá lớn nhất (ví dụ `SOL<=79.00`: `pm-AMM 38.7%` vs `Black-Scholes Fair 88.5%` → **`+49.9% BUY YES`**).
2. **0:15–0:35 (Gaussian Math & Volatility Slider):** Kéo thanh trượt **IV (`σ`)** để thấy đường cong Gaussian `pm-AMM` và điểm Fair Value $N(d_2)$ cập nhật tức thì + Quarter-Kelly sizing tự tính.
3. **0:35–0:65 (1-Tap Live Devnet Trade):** Chỉ ví Burner Wallet ở góc trên đã tự nạp sẵn **1,000 `mUSDC`** → bấm **Kelly** → bấm **Execute 1-Tap Buy YES** → bấm link **Solscan Devnet ↗** chứng minh giao dịch thật trên `GV1FMGHRYBjQLaghE5fnGuYCuCcpdt3GD5xEX3TwN16y`.
4. **0:65–0:85 (Why pm-AMM & Resolver):** Chuyển sang tab **Why pm-AMM & Math**, giới thiệu bộ CLI `scripts/perppulse-resolver.cjs` với 3-venue median oracle + SHA-256 proof hash.

---

## 3. Các Bước Đưa Lên Internet Công Khai Miễn Phí (5 Phút)
1. Đẩy thư mục `/home/antigravity/auto_earn_money/04_SOLANA_PERPS_PM_AMM_HACKATHON/perppulse` lên 1 repo **GitHub Public** (lưu ý `.gitignore` đã tự chặn `.devnet-builder-wallet.json`).
2. Deploy bản build `dist/` miễn phí lên **Cloudflare Pages** hoặc **Vercel** (kết nối repo GitHub, build command `npm run build`, output directory `dist`).
3. *(Tùy chọn tạo thêm traction thật — tiêu chí chấm nặng nhất của Spark!)* Chia sẻ link demo live lên X (`@zenvibe2005`) kèm lời mời cộng đồng trade thử miễn phí bằng 1-Tap Burner Wallet (1,000 mUSDC có sẵn!).
4. Nộp link **GitHub Repo + Live Demo URL + Video 60–90s** tại https://hackathons.solana.com/hackathons/perps-and-prediction-markets trước **05/12/2026**.
