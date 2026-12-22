import { ArrowUpRight } from "lucide-react";

import { InfoTip } from "./InfoTip";

interface Props {
  title: string;
  value: number | null; // 0..100, or null when unavailable (e.g. calibrating)
  subtitle?: string;
  tooltip?: string;
  variant?: "crimson" | "neutral";
  onClick?: () => void;
}

export function ArcGauge({ title, value, subtitle, tooltip, variant = "crimson", onClick }: Props) {
  const isAvailable = value !== null && Number.isFinite(value);
  const clamped = isAvailable ? Math.max(0, Math.min(100, Math.round(value))) : 0;
  const r = 64;
  const cx = 90;
  const cy = 84;
  const circumference = Math.PI * r;
  const dashOffset = circumference * (1 - clamped / 100);
  const gradId = `arc-grad-${title.replace(/\s+/g, "-").toLowerCase()}`;

  return (
    <div
      onClick={onClick}
      className={`siem-card flex flex-col justify-between p-4 ${onClick ? "cursor-pointer transition hover:border-[#F9103A]/40" : ""}`}
    >
      <div className="flex items-center justify-between">
        <span className="inline-flex items-center gap-1.5 text-[13px] font-medium text-[#E4E8F0]">
          {title}
          {tooltip && <InfoTip text={tooltip} />}
        </span>
        <ArrowUpRight className="h-4 w-4 text-[#9AA2B5]" />
      </div>

      <div className="relative mx-auto mt-1 flex w-full max-w-[180px] flex-col items-center">
        <svg viewBox="0 0 180 102" className="w-full overflow-visible">
          <defs>
            <linearGradient id={gradId} x1="0%" y1="100%" x2="100%" y2="0%">
              {variant === "crimson" ? (
                <>
                  <stop offset="0%" stopColor="#F9103A" />
                  <stop offset="65%" stopColor="#F96246" />
                  <stop offset="100%" stopColor="#FFEBB9" />
                </>
              ) : (
                <>
                  <stop offset="0%" stopColor="#8A91A2" />
                  <stop offset="60%" stopColor="#F4F6FA" />
                  <stop offset="100%" stopColor="#FFEBB9" />
                </>
              )}
            </linearGradient>
          </defs>

          {/* Scale labels */}
          <text x="14" y="92" fill="#8E96AA" fontSize="8.5" textAnchor="middle">0%</text>
          <text x="34" y="37" fill="#8E96AA" fontSize="8.5" textAnchor="middle">25%</text>
          <text x="90" y="13" fill="#8E96AA" fontSize="8.5" textAnchor="middle">50%</text>
          <text x="146" y="37" fill="#8E96AA" fontSize="8.5" textAnchor="middle">75%</text>
          <text x="166" y="92" fill="#8E96AA" fontSize="8.5" textAnchor="middle">100%</text>

          {/* Background track */}
          <path
            d={`M ${cx - r} ${cy} A ${r} ${r} 0 0 1 ${cx + r} ${cy}`}
            fill="none"
            stroke="#262B38"
            strokeWidth="7"
            strokeLinecap="round"
          />

          {/* Active progress arc */}
          {isAvailable && (
            <path
              d={`M ${cx - r} ${cy} A ${r} ${r} 0 0 1 ${cx + r} ${cy}`}
              fill="none"
              stroke={`url(#${gradId})`}
              strokeWidth="7"
              strokeLinecap="round"
              strokeDasharray={circumference}
              strokeDashoffset={dashOffset}
              style={{ transition: "stroke-dashoffset 0.5s ease" }}
            />
          )}
        </svg>

        <div className="-mt-9 text-center">
          <div className="flex items-baseline justify-center gap-0.5 font-semibold tracking-tight text-[#F4F6FA]">
            {isAvailable ? (
              <>
                <span className="text-3xl leading-none">{clamped}</span>
                <span className="text-xs text-[#A3ABBD]">%</span>
              </>
            ) : (
              <span className="text-3xl leading-none text-[#9AA2B5]">—</span>
            )}
          </div>
          {subtitle && <div className="mt-1 text-[11px] text-[#A3ABBD]">{subtitle}</div>}
        </div>
      </div>
    </div>
  );
}
