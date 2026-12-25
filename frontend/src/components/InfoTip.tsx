import { HelpCircle } from "lucide-react";

interface Props {
  text: string;
}

export function InfoTip({ text }: Props) {
  return (
    <span className="group relative inline-flex items-center align-middle">
      <HelpCircle className="h-3.5 w-3.5 cursor-help text-[#676E80] transition hover:text-[#E4E4E7]" />
      <span className="pointer-events-none absolute bottom-full left-1/2 z-40 mb-2 w-56 -translate-x-1/2 rounded-lg border border-white/15 bg-[#111114] px-2.5 py-2 text-[11px] font-normal leading-relaxed text-[#E4E4E7] opacity-0 shadow-xl transition group-hover:opacity-100">
        {text}
      </span>
    </span>
  );
}
