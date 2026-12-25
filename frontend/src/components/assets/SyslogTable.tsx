import type { SyslogRecord } from "../../api/types";

interface Props {
  syslog: SyslogRecord[];
}

export function SyslogTable({ syslog }: Props) {
  return (
    <div className="siem-card p-5">
      <h3 className="mb-3 text-[15px] font-medium text-[#FAFAFA]">Recent Syslog Events</h3>
      {syslog.length === 0 ? (
        <p className="text-sm text-[#A1A1AA]">No syslog messages recorded yet.</p>
      ) : (
        <div className="max-h-72 overflow-y-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-white/10 text-[#A1A1AA]">
              <tr>
                <th className="py-1.5 pr-3">Time</th>
                <th className="py-1.5 pr-3">Severity</th>
                <th className="py-1.5 pr-3">Device</th>
                <th className="py-1.5">Message</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/5">
              {syslog.map((s) => (
                <tr key={s.id}>
                  <td className="py-1.5 pr-3 font-mono text-[#A1A1AA]">{s.timestamp.slice(11, 19)}</td>
                  <td className="py-1.5 pr-3 font-semibold text-[#E4E4E7]">{s.severity}</td>
                  <td className="py-1.5 pr-3 font-mono text-[#D4D4D8]">
                    {s.device_id ? `d${s.device_id}` : s.source_ip || "-"}
                  </td>
                  <td className="py-1.5 text-[#E4E4E7]">{s.message}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
