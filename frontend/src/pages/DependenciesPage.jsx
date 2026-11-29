import React, { useEffect, useState } from 'react';
import { ExternalLink } from 'lucide-react';
import { getHistory, getScanResults } from '../services/api';

export default function DependenciesPage({ scanId }) {
  const [deps, setDeps] = useState([]);
  const [activeId, setActiveId] = useState(scanId);

  useEffect(() => {
    if (activeId) {
      getScanResults(activeId).then((r) => setDeps(r.dependencies || [])).catch(() => {});
    } else {
      getHistory().then((h) => {
        if (h.length > 0) setActiveId(h[0].scan_id);
      }).catch(() => {});
    }
  }, [activeId, scanId]);

  return (
    <div className="space-y-5">
      <div className="rg-card rounded-xl p-5">
        <h2 className="text-base font-bold text-white">Dependency Vulnerability Scanner</h2>
        <p className="text-xs text-slate-400 mt-1">Inspects requirements.txt & package.json against trusted OSV advisories without installing packages.</p>
      </div>

      {deps.length === 0 ? (
        <div className="rg-card rounded-xl p-8 text-center text-xs text-slate-400">
          No dependency manifests found in the selected scan.
        </div>
      ) : (
        <div className="rg-card rounded-xl p-5 overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead className="text-slate-400 border-b border-slate-800">
              <tr>
                <th className="py-2 pr-3">Package</th>
                <th className="py-2 pr-3">Ecosystem</th>
                <th className="py-2 pr-3">Version</th>
                <th className="py-2 pr-3">Advisory</th>
                <th className="py-2 pr-3">Status</th>
                <th className="py-2">Description</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {deps.map((d) => (
                <tr key={d.id}>
                  <td className="py-2.5 pr-3 font-semibold text-white">{d.package_name}</td>
                  <td className="py-2.5 pr-3 text-slate-400">{d.ecosystem}</td>
                  <td className="py-2.5 pr-3 font-mono text-slate-300">{d.detected_version}</td>
                  <td className="py-2.5 pr-3">
                    {d.advisory_url ? (
                      <a href={d.advisory_url} target="_blank" rel="noreferrer" className="text-[#38BDF8] inline-flex items-center gap-1 hover:underline">
                        {d.advisory_id} <ExternalLink className="w-3 h-3" />
                      </a>
                    ) : (
                      <span className="text-slate-400">{d.advisory_id}</span>
                    )}
                  </td>
                  <td className="py-2.5 pr-3">
                    <span className={`px-2 py-0.5 rounded-full text-[11px] ${
                      d.status === 'vulnerable' ? 'bg-[#EF4444]/15 text-[#EF4444]' :
                      d.status === 'clean' ? 'bg-[#22C55E]/15 text-[#22C55E]' :
                      'bg-[#FACC15]/15 text-[#FACC15]'
                    }`}>
                      {d.status}
                    </span>
                  </td>
                  <td className="py-2.5 text-slate-300">{d.description}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
