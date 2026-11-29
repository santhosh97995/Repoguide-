import React, { useEffect, useState } from 'react';
import { Download, FileText } from 'lucide-react';
import { getHistory } from '../services/api';

export default function ReportsPage() {
  const [scans, setScans] = useState([]);

  useEffect(() => {
    getHistory().then(setScans).catch(() => {});
  }, []);

  return (
    <div className="space-y-5">
      <div className="rg-card rounded-xl p-5">
        <h2 className="text-base font-bold text-white">Security Reports Export</h2>
        <p className="text-xs text-slate-400 mt-1">Download masked security audit reports in PDF, JSON, or CSV format. Raw credentials are never included.</p>
      </div>

      {scans.length === 0 ? (
        <div className="rg-card rounded-xl p-8 text-center text-xs text-slate-400">Run a scan first to export reports.</div>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {scans.map((s) => (
            <div key={s.scan_id} className="rg-card rounded-xl p-5 space-y-3">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <FileText className="w-4 h-4 text-[#38BDF8]" />
                  <span className="text-sm font-bold text-white">{s.repository_name}</span>
                </div>
                <span className="text-xs text-[#22C55E] font-semibold">Score: {s.security_score}/100</span>
              </div>
              <p className="text-xs text-slate-400">Scan #{s.scan_id} • {s.files_scanned} files • {s.total_findings} findings</p>
              <div className="flex gap-2 pt-1">
                {['pdf', 'json', 'csv'].map((fmt) => (
                  <a
                    key={fmt}
                    href={`/api/reports/${s.scan_id}/${fmt}`}
                    className="px-3 py-1.5 rounded-lg bg-[#111827] hover:bg-slate-800 border border-slate-700 text-xs font-semibold text-[#38BDF8] inline-flex items-center gap-1.5 uppercase"
                  >
                    <Download className="w-3.5 h-3.5" /> {fmt}
                  </a>
                ))}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
