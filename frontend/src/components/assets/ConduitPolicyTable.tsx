import type { ConduitPolicyRule } from "../../api/types";
import { formatZoneShort } from "../../utils/otGlossary";

interface Props {
  policies: ConduitPolicyRule[];
}

export function ConduitPolicyTable({ policies }: Props) {
  return (
    <div className="siem-card p-5">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-[14px] font-semibold text-[#FAFAFA]">
            IEC 62443 Zone-to-Zone Conduit Communication Policy ({policies.length} Rules)
          </h2>
          <p className="mt-0.5 text-xs text-[#71717A]">
            Enforced deterministically alongside the 2-of-3 ML Ensemble by the Hybrid Rule Engine.
          </p>
        </div>
      </div>
      {policies.length === 0 ? (
        <p className="text-xs text-[#7D869B]">No conduit policies loaded.</p>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-white/[0.08] text-[#7D869B]">
              <tr>
                <th className="py-2 pr-4 font-medium">Policy ID</th>
                <th className="py-2 pr-4 font-medium">Source Zone</th>
                <th className="py-2 pr-4 font-medium">Target Zone</th>
                <th className="py-2 pr-4 font-medium">Action</th>
                <th className="py-2 pr-4 font-medium">Protocols</th>
                <th className="py-2 font-medium">Rationale</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/[0.05]">
              {policies.map((p) => (
                <tr key={p.policy_id} className="hover:bg-white/[0.02]">
                  <td className="py-3 pr-4 font-mono text-[#E4E4E7]">{p.policy_id}</td>
                  <td className="py-3 pr-4 text-[#E4E4E7]">{formatZoneShort(p.source_zone)}</td>
                  <td className="py-3 pr-4 text-[#E4E4E7]">{formatZoneShort(p.target_zone)}</td>
                  <td className="py-3 pr-4">
                    <span
                      className={`rounded border px-2 py-0.5 font-mono text-[10px] font-semibold ${
                        p.action === "ALLOW"
                          ? "border-[#22C55E]/35 bg-[#22C55E]/12 text-[#86EFAC]"
                          : "border-[#EF4444]/45 bg-[#EF4444]/15 text-[#FCA5A5]"
                      }`}
                    >
                      {p.action}
                    </span>
                  </td>
                  <td className="py-3 pr-4 font-mono text-[11px] text-[#D4D4D8]">{p.protocols}</td>
                  <td className="py-3 text-[#939CB0]">{p.rationale}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
