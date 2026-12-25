import {
  Area,
  CartesianGrid,
  ComposedChart,
  Line,
  ReferenceLine,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

import type { ScorePoint } from "../api/types";

interface Props {
  scores: ScorePoint[];
  threshold: number | null;
  onAlertClick?: (incidentId: number) => void;
}

interface ChartRow {
  time: string;
  score: number;
  alert: number | null;
  incidentId: number | null;
  attack: string;
}

export function ScoreChart({ scores, threshold, onAlertClick }: Props) {
  if (!scores.length) {
    return (
      <div className="flex h-64 items-center justify-center rounded-lg border border-white/[0.06] bg-[#09090B] text-xs text-[#71717A]">
        Waiting for live telemetry windows...
      </div>
    );
  }

  const data: ChartRow[] = scores.map((s) => ({
    time: s.data_timestamp.slice(11, 16),
    score: Number(s.score.toFixed(4)),
    alert: s.alert_triggered ? Number(s.score.toFixed(4)) : null,
    incidentId: s.incident_id,
    attack: s.attack_type,
  }));

  return (
    <div className="h-64 w-full">
      <ResponsiveContainer width="100%" height="100%">
        <ComposedChart data={data} margin={{ top: 10, right: 12, left: -10, bottom: 0 }}>
          <defs>
            <linearGradient id="scoreSlateArea" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#94A3B8" stopOpacity={0.22} />
              <stop offset="65%" stopColor="#94A3B8" stopOpacity={0.05} />
              <stop offset="100%" stopColor="#09090B" stopOpacity={0} />
            </linearGradient>
          </defs>
          <CartesianGrid
            strokeDasharray="3 4"
            vertical={true}
            horizontal={false}
            stroke="rgba(255,255,255,0.06)"
          />
          <XAxis
            dataKey="time"
            stroke="#71717A"
            fontSize={10}
            tickLine={false}
            axisLine={{ stroke: "rgba(255,255,255,0.08)" }}
            minTickGap={28}
          />
          <YAxis stroke="#71717A" fontSize={10} tickLine={false} axisLine={false} width={44} />
          <Tooltip
            contentStyle={{
              backgroundColor: "#111114",
              border: "1px solid rgba(255,255,255,0.12)",
              borderRadius: "10px",
              fontSize: "12px",
              color: "#FAFAFA",
            }}
          />
          {threshold !== null && (
            <ReferenceLine
              y={threshold}
              stroke="#A1A1AA"
              strokeOpacity={0.7}
              strokeDasharray="4 4"
              strokeWidth={1.25}
              label={{
                value: `Threshold ${threshold.toFixed(2)}`,
                fill: "#A1A1AA",
                fontSize: 10,
                position: "insideTopRight",
              }}
            />
          )}
          <Area
            type="monotone"
            dataKey="score"
            stroke="#94A3B8"
            strokeWidth={1.75}
            fill="url(#scoreSlateArea)"
            dot={false}
            isAnimationActive={false}
            name="Anomaly Score"
          />
          <Line
            type="monotone"
            dataKey="alert"
            stroke="transparent"
            isAnimationActive={false}
            name="Confirmed Alert"
            dot={(dotProps) => {
              const { cx, cy, payload, index } = dotProps as {
                cx?: number;
                cy?: number;
                payload?: ChartRow;
                index?: number;
              };
              if (cx === undefined || cy === undefined || payload?.alert === null) {
                return <g key={`empty-${index}`} />;
              }
              return (
                <circle
                  key={`alert-${index}`}
                  cx={cx}
                  cy={cy}
                  r={4.5}
                  fill="#EF4444"
                  stroke="#FAFAFA"
                  strokeWidth={1.5}
                  className={payload?.incidentId ? "cursor-pointer" : ""}
                  onClick={() => {
                    if (payload?.incidentId && onAlertClick) {
                      onAlertClick(payload.incidentId);
                    }
                  }}
                />
              );
            }}
          />
        </ComposedChart>
      </ResponsiveContainer>
    </div>
  );
}
