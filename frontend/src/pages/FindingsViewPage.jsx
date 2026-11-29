import React, { useEffect, useState } from 'react';
import { Eye } from 'lucide-react';
import { getFindings, updateFindingStatus } from '../services/api';
import SeverityBadge from '../components/SeverityBadge';
import FindingModal from '../components/FindingModal';

export default function FindingsViewPage({ category, title, subtitle, scanId }) {
  const [items, setItems] = useState([]);
  const [severity, setSeverity] = useState('');
  const [selected, setSelected] = useState(null);

  const load = () => {
    const params = { category };
    if (scanId) params.scan_id = scanId;
    if (severity) params.severity = severity;
    getFindings(params).then((r) => setItems(r.items)).catch(() => {});
  };

  useEffect(() => { load(); }, [category, scanId, severity]);

  const handleStatus = async (id, status) => {
    await updateFindingStatus(id, status);
    setSelected(null);
    load();
  };

  return (
    <div className="space-y-5">
      <div className="rg-card rounded-xl p-5 flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-base font-bold text-white">{title}</h2>
          <p className="text-xs text-slate-400 mt-0.5">{subtitle}</p>
        </div>
        <select
          value={severity}
          onChange={(e) => setSeverity(e.target.value)}
          className="px-3 py-2 rounded-lg bg-[#080B12] border border-slate-700 text-xs text-slate-200"
        >
          <option value="">All Severities</option>
          <option value="Critical">Critical</option>
          <option value="High">High</option>
          <option value="Medium">Medium</option>
          <option value="Low">Low</option>
        </select>
      </div>

      {items.length === 0 ? (
        <div className="rg-card rounded-xl p-8 text-center text-xs text-slate-400">
          No findings recorded in this category yet.
        </div>
      ) : (
        <div className="rg-card rounded-xl p-5 overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead className="text-slate-400 border-b border-slate-800">
              <tr>
                <th className="py-2 pr-3">Rule</th>
                <th className="py-2 pr-3">File</th>
                <th className="py-2 pr-3">Line</th>
                <th className="py-2 pr-3">Issue</th>
                <th className="py-2 pr-3">Masked Evidence</th>
                <th className="py-2 pr-3">Severity</th>
                <th className="py-2">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {items.map((f) => (
                <tr key={f.id}>
                  <td className="py-2.5 pr-3 font-mono text-[#38BDF8]">{f.rule_id}</td>
                  <td className="py-2.5 pr-3 font-mono text-slate-200">{f.file_path}</td>
                  <td className="py-2.5 pr-3 text-slate-400">{f.line_number}</td>
                  <td className="py-2.5 pr-3 text-slate-300">{f.description}</td>
                  <td className="py-2.5 pr-3 font-mono text-amber-300 max-w-xs truncate">{f.masked_evidence}</td>
                  <td className="py-2.5 pr-3"><SeverityBadge severity={f.severity} /></td>
                  <td className="py-2.5">
                    <button onClick={() => setSelected(f)} className="inline-flex items-center gap-1 text-[#38BDF8] hover:underline">
                      <Eye className="w-3.5 h-3.5" /> Inspect
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <FindingModal finding={selected} onClose={() => setSelected(null)} onStatusChange={handleStatus} />
    </div>
  );
}
