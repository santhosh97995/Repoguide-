import React, { useEffect, useState } from 'react';
import { Activity, AlertOctagon, Eye, FileCode, FolderGit2, ShieldCheck } from 'lucide-react';
import { Bar, BarChart, Cell, Line, LineChart, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { getDashboard, updateFindingStatus } from '../services/api';
import SeverityBadge from '../components/SeverityBadge';
import FindingModal from '../components/FindingModal';

const SEV_COLORS = { Critical: '#EF4444', High: '#F97316', Medium: '#FACC15', Low: '#38BDF8' };

export default function OverviewPage({ onOpenScanner }) {
  const [data, setData] = useState(null);
  const [selected, setSelected] = useState(null);

  const load = () => getDashboard().then(setData).catch(() => {});
  useEffect(() => { load(); }, []);

  const handleStatus = async (id, status) => {
    await updateFindingStatus(id, status);
    setSelected(null);
    load();
  };

  if (!data) {
    return <div className="text-sm text-slate-400">Loading security overview...</div>;
  }

  const s = data.summary;
  const stats = [
    { label: 'Repositories Scanned', value: s.total_repositories_scanned, icon: FolderGit2, color: 'text-[#38BDF8]' },
    { label: 'Files Analyzed', value: s.total_files_analyzed, icon: FileCode, color: 'text-slate-300' },
    { label: 'Total Findings', value: s.total_findings, icon: AlertOctagon, color: 'text-[#FACC15]' },
    { label: 'Heuristic Security Score', value: s.latest_security_score !== null ? `${s.latest_security_score}/100` : '—', icon: ShieldCheck, color: 'text-[#22C55E]' },
  ];

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        {stats.map((st) => (
          <div key={st.label} className="rg-card rounded-xl p-5">
            <div className="flex items-center justify-between text-xs text-slate-400">
              <span>{st.label}</span>
              <st.icon className={`w-4 h-4 ${st.color}`} />
            </div>
            <div className="text-2xl font-bold text-[#F8FAFC] mt-2">{st.value}</div>
          </div>
        ))}
      </div>

      <div className="rg-card rounded-xl p-4 flex flex-wrap items-center justify-between gap-4 text-xs">
        <div className="flex flex-wrap gap-4">
          <span className="text-[#EF4444] font-semibold">Critical: {s.critical_findings}</span>
          <span className="text-orange-400 font-semibold">High: {s.high_findings}</span>
          <span className="text-[#FACC15] font-semibold">Medium: {s.medium_findings}</span>
          <span className="text-[#38BDF8] font-semibold">Low: {s.low_findings}</span>
        </div>
        <div className="flex items-center gap-3 text-slate-400">
          <Activity className="w-4 h-4 text-[#38BDF8]" />
          <span>Latest Status: <strong className="text-white">{s.latest_scan_status}</strong> ({s.latest_scan_duration}s)</span>
        </div>
      </div>

      {s.total_repositories_scanned === 0 ? (
        <div className="rg-card rounded-xl p-10 text-center space-y-3">
          <p className="text-sm text-slate-300">No repositories scanned yet. Run a scan or click Try Demo Scan to inspect real findings.</p>
          <button onClick={onOpenScanner} className="px-4 py-2 rounded-lg bg-[#38BDF8] text-[#080B12] text-xs font-bold">
            Open Repository Scanner
          </button>
        </div>
      ) : (
        <>
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
            <div className="rg-card rounded-xl p-5">
              <h3 className="text-xs font-semibold text-slate-300 mb-3">Severity Distribution</h3>
              <div className="h-52">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie data={data.severity_distribution} dataKey="value" nameKey="name" innerRadius={42} outerRadius={72}>
                      {data.severity_distribution.map((e) => <Cell key={e.name} fill={SEV_COLORS[e.name]} />)}
                    </Pie>
                    <Tooltip contentStyle={{ backgroundColor: '#111827', borderColor: '#334155', fontSize: 12 }} />
                  </PieChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="rg-card rounded-xl p-5">
              <h3 className="text-xs font-semibold text-slate-300 mb-3">Findings by Category</h3>
              <div className="h-52">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={data.category_distribution}>
                    <XAxis dataKey="category" stroke="#94a3b8" fontSize={11} />
                    <YAxis stroke="#94a3b8" fontSize={11} />
                    <Tooltip contentStyle={{ backgroundColor: '#111827', borderColor: '#334155', fontSize: 12 }} />
                    <Bar dataKey="count" fill="#38BDF8" radius={[6, 6, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="rg-card rounded-xl p-5">
              <h3 className="text-xs font-semibold text-slate-300 mb-3">Security Score Trend</h3>
              <div className="h-52">
                <ResponsiveContainer width="100%" height="100%">
                  <LineChart data={data.score_trend}>
                    <XAxis dataKey="scan" stroke="#94a3b8" fontSize={11} />
                    <YAxis domain={[0, 100]} stroke="#94a3b8" fontSize={11} />
                    <Tooltip contentStyle={{ backgroundColor: '#111827', borderColor: '#334155', fontSize: 12 }} />
                    <Line type="monotone" dataKey="score" stroke="#22C55E" strokeWidth={2.5} />
                  </LineChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>

          <div className="rg-card rounded-xl p-5">
            <h3 className="text-sm font-semibold text-white mb-3">Recent Security Findings</h3>
            <div className="overflow-x-auto">
              <table className="w-full text-xs text-left">
                <thead className="text-slate-400 border-b border-slate-800">
                  <tr>
                    <th className="py-2 pr-3">ID</th>
                    <th className="py-2 pr-3">File Path</th>
                    <th className="py-2 pr-3">Issue</th>
                    <th className="py-2 pr-3">Severity</th>
                    <th className="py-2 pr-3">Line</th>
                    <th className="py-2 pr-3">Status</th>
                    <th className="py-2">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {data.recent_findings.map((f) => (
                    <tr key={f.id}>
                      <td className="py-2.5 pr-3 text-slate-400">#{f.id}</td>
                      <td className="py-2.5 pr-3 font-mono text-slate-200">{f.file_path}</td>
                      <td className="py-2.5 pr-3 text-slate-300">{f.description}</td>
                      <td className="py-2.5 pr-3"><SeverityBadge severity={f.severity} /></td>
                      <td className="py-2.5 pr-3 text-slate-400">{f.line_number}</td>
                      <td className="py-2.5 pr-3 text-slate-300">{f.status}</td>
                      <td className="py-2.5">
                        <button onClick={() => setSelected(f)} className="inline-flex items-center gap-1 text-[#38BDF8] hover:underline">
                          <Eye className="w-3.5 h-3.5" /> Details
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}

      <FindingModal finding={selected} onClose={() => setSelected(null)} onStatusChange={handleStatus} />
    </div>
  );
}
