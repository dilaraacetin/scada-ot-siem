import type { ReactNode } from "react";

export interface SubTabItem {
  id: string;
  label: string;
  count?: number;
}

interface PageHeaderProps {
  title: string;
  subtitle?: string;
  rightSlot?: ReactNode;
  subTabs?: SubTabItem[];
  activeSubTab?: string;
  onSubTabChange?: (id: string) => void;
}

export function PageHeader({
  title,
  subtitle,
  rightSlot,
  subTabs,
  activeSubTab,
  onSubTabChange,
}: PageHeaderProps) {
  return (
    <div className="mb-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-[22px] font-semibold tracking-tight text-[#FAFAFA]">{title}</h1>
          {subtitle && <p className="mt-0.5 text-xs text-[#A1A1AA]">{subtitle}</p>}
        </div>
        {rightSlot && <div className="flex items-center gap-2">{rightSlot}</div>}
      </div>

      {subTabs && subTabs.length > 0 && onSubTabChange && (
        <div className="mt-3.5 flex items-center gap-6 border-b border-white/[0.08]">
          {subTabs.map((item) => {
            const active = activeSubTab === item.id;
            return (
              <button
                key={item.id}
                onClick={() => onSubTabChange(item.id)}
                className={`relative pb-2.5 text-[13px] font-medium transition ${
                  active ? "text-[#FAFAFA]" : "text-[#71717A] hover:text-[#D4D4D8]"
                }`}
              >
                <span className="inline-flex items-center gap-1.5">
                  {item.label}
                  {item.count !== undefined && (
                    <span
                      className={`rounded-md px-1.5 py-0.5 font-mono text-[10px] tabular-nums ${
                        active ? "bg-white/12 text-[#FAFAFA]" : "bg-white/[0.04] text-[#71717A]"
                      }`}
                    >
                      {item.count}
                    </span>
                  )}
                </span>
                {active && (
                  <span className="absolute inset-x-0 -bottom-px h-[2px] rounded-full bg-[#FAFAFA]" />
                )}
              </button>
            );
          })}
        </div>
      )}
    </div>
  );
}

export interface KpiItem {
  label: string;
  value: string | number;
  caption: string;
  accent?: "default" | "crimson" | "coral" | "cream" | "ice" | "green";
  badge?: string;
}

const VALUE_ACCENT_CLS: Record<NonNullable<KpiItem["accent"]>, string> = {
  default: "text-[#FAFAFA]",
  crimson: "text-[#EF4444]",
  coral: "text-[#EAB308]",
  cream: "text-[#FAFAFA]",
  ice: "text-[#E4E4E7]",
  green: "text-[#4ADE80]",
};

export function KpiStrip({ items }: { items: KpiItem[] }) {
  return (
    <div className="siem-kpi-strip grid grid-cols-2 divide-y divide-white/[0.07] sm:divide-y-0 lg:grid-cols-4 lg:divide-x">
      {items.map((item) => (
        <div key={item.label} className="px-5 py-4">
          <div className="text-[12px] font-medium text-[#A1A1AA]">{item.label}</div>
          <div className="mt-1.5 flex items-baseline gap-2">
            <span
              className={`font-mono text-[24px] font-semibold leading-none tracking-tight tabular-nums ${
                VALUE_ACCENT_CLS[item.accent ?? "default"]
              }`}
            >
              {item.value}
            </span>
            {item.badge && (
              <span className="rounded border border-white/12 bg-white/[0.05] px-1.5 py-0.5 font-mono text-[10px] text-[#D4D4D8]">
                {item.badge}
              </span>
            )}
          </div>
          <div className="mt-1.5 text-[11px] text-[#71717A]">{item.caption}</div>
        </div>
      ))}
    </div>
  );
}
