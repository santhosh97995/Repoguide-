import React, { useEffect, useState } from 'react';
import { GitCompare, Trash2 } from 'lucide-react';
import { compareScans, deleteScan, getHistory } from '../services/api';

export default function HistoryPage({ onSelectScan }) {
  const [scans, setScans] = useState([]);
  const [scanA, setScanA] = useState('');
  const [scanB, setScanB] = useState('');
  const [diff, setDiff] = useState(null);

  const load = () => getHistory().then(setScans).catch(() => {});
  useEffect(() => { load(); }, []);

  const handleDelete = async (id) => {
    await deleteScan(id);
    load();
  };

  const handleCompare = async () => {
    if (!scanA || !scanB) return;
    const res = await compareScans(scanA, scanB);
    setDiff(res);
  };

  return (
    <div className="space-y-6">
      <div className="rg-card rounded-xl p-5 space-y-3">
        <h2 className="text-base font-bold text-white">Compare Two Scans</h2>
        <div className="flex flex-wrap gap-3 items-center">
          <select value={scanA} onChange={(e) => setScanA(e.target.value)} className="px-3 py-2 rounded-lg bg-[#080B12] border border-slate-700 text-xs">
            <option value="">Baseline Scan A</option>
            {scans.map((s) => <option key={s.scan_id} value={s.scan_id}>#{s.scan_id} {s.repository_name} ({s.security_score})</option>)}
          </select>
          <select value={scanB} onChange={(e) => setScanB(e.target.value)} className="px-3 py-2 rounded-lg bg-[#080B12] border border-slate-700 text-xs">
            <option value="">Target Scan B</option>
            {scans.map((s) => <option key={s.scan_id} value={s.scan_id}>#{s.scan_id} {s.repository_name} ({s.security_score})</option>)}
          </select>
          <button onClick={handleCompare} className="px-4 py-2 rounded-lg bg-[#38BDF8] text-[#080B12] text-xs font-bold inline-flex items-center gap-1.5">
            <GitCompare className="w-3.5 h-3.5" /> Compare
          </button>
        </div>
        {diff && (
          <div className="p-4 rounded-lg bg-[#080B12] border border-slate-800 text-xs grid grid-cols-2 md:grid-cols-4 gap-3">
            <div>Score Delta: <strong className={diff.score_delta >= 0 ? 'text-[#22C55E]' : 'text-[#EF4444]'}>{diff.score_delta >= 0 ? `+${diff.score_delta}` : diff.score_delta}</strong></div>
            <div>Newly Detected: <strong className="text-[#EF4444]">{diff.newly_detected.length}</strong></div>
            <div>Resolved: <strong className="text-[#22C55E]">{diff.resolved.length}</strong></div>
            <div>Unchanged: <strong className="text-slate-300">{diff.unchanged_count}</strong></div>
          </div>
        )}
      </div>

      <div className="rg-card rounded-xl p-5 overflow-x-auto">
        <h3 className="text-sm font-semibold text-white mb-3">Completed Scan History</h3>
        <table className="w-full text-xs text-left">
          <thead className="text-slate-400 border-b border-slate-800">
            <tr>
              <th className="py-2 pr-3">ID</th>
              <th className="py-2 pr-3">Repository</th>
              <th className="py-2 pr-3">Type</th>
              <th className="py-2 pr-3">Score</th>
              <th className="py-2 pr-3">Findings</th>
              <th className="py-2 pr-3">Status</th>
              <th className="py-2">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {scans.map((s) => (
              <tr key={s.scan_id}>
                <td className="py-2.5 pr-3 text-slate-400">#{s.scan_id}</td>
                <td className="py-2.5 pr-3 font-semibold text-white">{s.repository_name}</td>
                <td className="py-2.5 pr-3 text-slate-400">{s.source_type}</td>
                <td className="py-2.5 pr-3 font-bold text-[#22C55E]">{s.security_score}/100</td>
                <td className="py-2.5 pr-3 text-slate-300">{s.total_findings}</td>
                <td className="py-2.5 pr-3 text-slate-300">{s.scan_status}</td>
                <td className="py-2.5 flex items-center gap-3">
                  <button onClick={() => onSelectScan(s.scan_id)} className="text-[#38BDF8] hover:underline">View</button>
                  <button onClick={() => handleDelete(s.scan_id)} className="text-[#EF4444] hover:underline inline-flex items-center gap-1">
                    <Trash2 className="w-3.5 h-3.5" /> Delete
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
