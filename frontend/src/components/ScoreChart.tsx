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
      <div className="flex h-64 items-center justify-center rounded-lg border border-white/5 bg-[#0C0E14] text-xs text-[#7D8496]">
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
            <linearGradient id="scoreCrimsonArea" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#F9103A" stopOpacity={0.28} />
              <stop offset="55%" stopColor="#F96246" stopOpacity={0.08} />
              <stop offset="100%" stopColor="#090B11" stopOpacity={0} />
            </linearGradient>
          </defs>
          <CartesianGrid strokeDasharray="3 4" vertical={true} horizontal={false} stroke="rgba(244,246,250,0.07)" />
          <XAxis
            dataKey="time"
            stroke="#5D6475"
            fontSize={10}
            tickLine={false}
            axisLine={{ stroke: "rgba(244,246,250,0.08)" }}
            minTickGap={28}
          />
          <YAxis stroke="#5D6475" fontSize={10} tickLine={false} axisLine={false} width={44} />
          <Tooltip
            contentStyle={{
              backgroundColor: "#0D1017",
              border: "1px solid rgba(244,246,250,0.12)",
              borderRadius: "10px",
              fontSize: "12px",
              color: "#F4F6FA",
            }}
          />
          {threshold !== null && (
            <ReferenceLine
              y={threshold}
              stroke="#FFEBB9"
              strokeOpacity={0.75}
              strokeDasharray="5 5"
              strokeWidth={1.5}
              label={{
                value: `Threshold ${threshold.toFixed(2)}`,
                fill: "#FFEBB9",
                fontSize: 10,
                position: "insideTopRight",
              }}
            />
          )}
          <Area
            type="monotone"
            dataKey="score"
            stroke="#F96246"
            strokeWidth={1.8}
            fill="url(#scoreCrimsonArea)"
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
                  r={5}
                  fill="#F9103A"
                  stroke="#FFEBB9"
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
