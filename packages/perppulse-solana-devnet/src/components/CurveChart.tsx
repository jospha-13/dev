import React from "react";
import { normCdf } from "../lib/oracle";

interface CurveChartProps {
  ammYesPrice: number;
  fairYesPrice: number;
  asset: string;
  strikePrice: number;
  spotPrice: number;
  direction: "above" | "below";
}

/**
 * Interactive SVG visualization of Paradigm's Gaussian pm-AMM invariant P(z) = Φ(z)
 * contrasting current on-chain AMM probability vs Black-Scholes fair N(d2) probability.
 */
export const CurveChart: React.FC<CurveChartProps> = ({
  ammYesPrice,
  fairYesPrice,
  asset,
  strikePrice,
  spotPrice,
  direction,
}) => {
  const width = 640;
  const height = 185;
  const padX = 36;
  const padY = 20;
  const innerW = width - padX * 2;
  const innerH = height - padY * 2;

  // Approximate inverse normal for plotting z in [-3, +3]
  const invNormApprox = (p: number) => {
    const clamped = Math.max(0.004, Math.min(0.996, p));
    let lo = -3.2;
    let hi = 3.2;
    for (let i = 0; i < 36; i++) {
      const mid = (lo + hi) / 2;
      if (normCdf(mid) < clamped) lo = mid;
      else hi = mid;
    }
    return (lo + hi) / 2;
  };

  const toX = (z: number) => padX + ((z + 3) / 6) * innerW;
  const toY = (p: number) => padY + (1 - p) * innerH;

  const points: string[] = [];
  for (let i = 0; i <= 80; i++) {
    const z = -3 + (6 * i) / 80;
    const p = normCdf(z);
    points.push(`${toX(z).toFixed(1)},${toY(p).toFixed(1)}`);
  }

  const ammZ = invNormApprox(ammYesPrice);
  const fairZ = invNormApprox(fairYesPrice);
  const ammX = toX(ammZ);
  const ammY = toY(ammYesPrice);
  const fairX = toX(fairZ);
  const fairY = toY(fairYesPrice);

  const edgeColor = fairYesPrice >= ammYesPrice ? "#10b981" : "#ef4444";

  return (
    <svg
      className="chart-svg"
      viewBox={`0 0 ${width} ${height}`}
      role="img"
      aria-label={`pm-AMM curve comparing ${asset} AMM price against Black-Scholes fair value`}
    >
      {/* Horizontal probability reference lines */}
      {[0.25, 0.5, 0.75].map((lvl) => (
        <g key={lvl}>
          <line
            x1={padX}
            y1={toY(lvl)}
            x2={width - padX}
            y2={toY(lvl)}
            stroke="rgba(255,255,255,0.06)"
            strokeDasharray="3 4"
          />
          <text
            x={padX - 6}
            y={toY(lvl) + 3}
            textAnchor="end"
            fill="#64748b"
            fontSize="10"
            fontFamily="JetBrains Mono, monospace"
          >
            {Math.round(lvl * 100)}%
          </text>
        </g>
      ))}

      {/* pm-AMM Gaussian Curve Φ((y-x)/L_eff) */}
      <polyline
        fill="none"
        stroke="rgba(148, 163, 184, 0.55)"
        strokeWidth="2"
        points={points.join(" ")}
      />

      {/* Edge Bridge Line between AMM & Black-Scholes Fair Value */}
      <line
        x1={ammX}
        y1={ammY}
        x2={fairX}
        y2={fairY}
        stroke={edgeColor}
        strokeWidth="2.5"
        strokeDasharray="4 3"
      />

      {/* On-chain pm-AMM Marker */}
      <circle cx={ammX} cy={ammY} r="5.5" fill="#f1f5f9" stroke="#0b0e11" strokeWidth="2" />
      <text
        x={Math.min(Math.max(ammX, 85), width - 95)}
        y={ammY > 45 ? ammY - 11 : ammY + 18}
        textAnchor="middle"
        fill="#f1f5f9"
        fontSize="10.5"
        fontWeight="600"
        fontFamily="JetBrains Mono, monospace"
      >
        pm-AMM {(ammYesPrice * 100).toFixed(1)}%
      </text>

      {/* Black-Scholes Fair Value Marker */}
      <circle cx={fairX} cy={fairY} r="6" fill={edgeColor} stroke="#0b0e11" strokeWidth="2" />
      <text
        x={Math.min(Math.max(fairX, 95), width - 95)}
        y={fairY < height - 42 ? fairY + 18 : fairY - 12}
        textAnchor="middle"
        fill={edgeColor}
        fontSize="10.5"
        fontWeight="700"
        fontFamily="JetBrains Mono, monospace"
      >
        BS Fair {(fairYesPrice * 100).toFixed(1)}%
      </text>

      {/* Bottom Axis Caption */}
      <text
        x={padX}
        y={height - 3}
        fill="#64748b"
        fontSize="10"
        fontFamily="JetBrains Mono, monospace"
      >
        {asset} Spot ${spotPrice.toLocaleString("en-US", { maximumFractionDigits: 2 })} vs Strike{" "}
        {direction === "above" ? ">=" : "<="} ${strikePrice.toLocaleString("en-US")}
      </text>
      <text
        x={width - padX}
        y={height - 3}
        textAnchor="end"
        fill="#64748b"
        fontSize="10"
        fontFamily="JetBrains Mono, monospace"
      >
        Curve: P = Φ((y − x) / L_eff)
      </text>
    </svg>
  );
};
