import React, { useEffect, useState } from 'react';
import { FolderOpen, Github, Play, StopCircle, Upload } from 'lucide-react';
import { cancelScan, getScanStatus, startDemoScan, startGithubScan, startLocalScan, startZipScan } from '../services/api';

export default function ScannerPage({ onScanComplete }) {
  const [mode, setMode] = useState('github'); // github | local | zip
  const [githubUrl, setGithubUrl] = useState('');
  const [localPath, setLocalPath] = useState('');
  const [zipFile, setZipFile] = useState(null);
  const [includeGitHistory, setIncludeGitHistory] = useState(false);
  const [checkDeps, setCheckDeps] = useState(true);
  const [activeScan, setActiveScan] = useState(null);
  const [error, setError] = useState('');

  useEffect(() => {
    if (!activeScan || ['completed', 'failed', 'cancelled'].includes(activeScan.scan_status)) return;
    const timer = setInterval(() => {
      getScanStatus(activeScan.scan_id).then((st) => {
        setActiveScan(st);
        if (st.scan_status === 'completed') onScanComplete(st.scan_id);
      }).catch(() => {});
    }, 900);
    return () => clearInterval(timer);
  }, [activeScan]);

  const launch = async (fn) => {
    setError('');
    try {
      const res = await fn();
      const st = await getScanStatus(res.scan_id);
      setActiveScan(st);
    } catch (err) {
      setError(err.response?.data?.detail || err.message);
    }
  };

  const handleSubmit = (e) => {
    e.preventDefault();
    if (mode === 'github') {
      launch(() => startGithubScan({ repository_url: githubUrl, include_git_history: includeGitHistory, check_dependencies: checkDeps }));
    } else if (mode === 'local') {
      launch(() => startLocalScan({ folder_path: localPath, include_git_history: includeGitHistory, check_dependencies: checkDeps }));
    } else if (zipFile) {
      const fd = new FormData();
      fd.append('file', zipFile);
      fd.append('include_git_history', String(includeGitHistory));
      fd.append('check_dependencies', String(checkDeps));
      launch(() => startZipScan(fd));
    }
  };

  return (
    <div className="space-y-6">
      <div className="rg-card rounded-xl p-6 flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-base font-bold text-white">Repository Security Scanner</h2>
          <p className="text-xs text-slate-400 mt-1">Scan authorized GitHub repositories, local folders, or ZIP archives without executing source code.</p>
        </div>
        <button
          onClick={() => launch(startDemoScan)}
          className="px-4 py-2.5 rounded-lg bg-[#22C55E] hover:bg-[#22C55E]/90 text-[#080B12] text-xs font-bold flex items-center gap-2"
        >
          <Play className="w-4 h-4" /> Try Demo Scan
        </button>
      </div>

      <div className="rg-card rounded-xl p-6 space-y-5">
        <div className="flex gap-2">
          {[
            { id: 'github', label: 'GitHub Repository', icon: Github },
            { id: 'local', label: 'Local Project Folder', icon: FolderOpen },
            { id: 'zip', label: 'ZIP Archive Upload', icon: Upload },
          ].map(({ id, label, icon: Icon }) => (
            <button
              key={id}
              type="button"
              onClick={() => setMode(id)}
              className={`px-4 py-2 rounded-lg text-xs font-semibold flex items-center gap-2 border transition ${
                mode === id ? 'bg-[#38BDF8]/15 border-[#38BDF8] text-[#38BDF8]' : 'bg-[#111827] border-slate-800 text-slate-400'
              }`}
            >
              <Icon className="w-4 h-4" /> {label}
            </button>
          ))}
        </div>

        {error && <div className="p-3 rounded-lg bg-[#EF4444]/15 border border-[#EF4444]/40 text-xs text-[#EF4444]">{error}</div>}

        <form onSubmit={handleSubmit} className="space-y-4">
          {mode === 'github' && (
            <input
              required
              value={githubUrl}
              onChange={(e) => setGithubUrl(e.target.value)}
              placeholder="https://github.com/owner/repository"
              className="w-full px-4 py-2.5 rounded-lg bg-[#080B12] border border-slate-700 text-sm text-white focus:border-[#38BDF8] focus:outline-none"
            />
          )}
          {mode === 'local' && (
            <input
              required
              value={localPath}
              onChange={(e) => setLocalPath(e.target.value)}
              placeholder="C:\Projects\my-python-app"
              className="w-full px-4 py-2.5 rounded-lg bg-[#080B12] border border-slate-700 text-sm text-white focus:border-[#38BDF8] focus:outline-none"
            />
          )}
          {mode === 'zip' && (
            <input
              type="file"
              accept=".zip"
              required
              onChange={(e) => setZipFile(e.target.files?.[0] || null)}
              className="w-full px-4 py-2.5 rounded-lg bg-[#080B12] border border-slate-700 text-sm text-slate-300"
            />
          )}

          <div className="flex flex-wrap gap-6 text-xs text-slate-300">
            <label className="flex items-center gap-2">
              <input type="checkbox" checked={checkDeps} onChange={(e) => setCheckDeps(e.target.checked)} />
              Check dependencies against OSV vulnerability database
            </label>
            <label className="flex items-center gap-2">
              <input type="checkbox" checked={includeGitHistory} onChange={(e) => setIncludeGitHistory(e.target.checked)} />
              Include Git commit history scan (last 10 commits)
            </label>
          </div>

          <button type="submit" className="px-6 py-2.5 rounded-lg bg-[#38BDF8] text-[#080B12] text-xs font-bold">
            Start Security Scan
          </button>
        </form>
      </div>

      {activeScan && (
        <div className="rg-card rounded-xl p-6 space-y-3">
          <div className="flex items-center justify-between text-xs">
            <span className="font-semibold text-white">{activeScan.repository_name} — {activeScan.current_stage}</span>
            <div className="flex items-center gap-3">
              <span className="text-[#38BDF8] font-bold">{activeScan.progress_pct}%</span>
              {activeScan.scan_status === 'running' && (
                <button onClick={() => cancelScan(activeScan.scan_id)} className="text-[#EF4444] flex items-center gap-1">
                  <StopCircle className="w-4 h-4" /> Cancel
                </button>
              )}
            </div>
          </div>
          <div className="w-full h-2.5 bg-[#080B12] rounded-full overflow-hidden">
            <div className="h-full bg-[#38BDF8] transition-all duration-300" style={{ width: `${activeScan.progress_pct}%` }} />
          </div>
          {activeScan.scan_status === 'completed' && (
            <div className="text-xs text-[#22C55E]">
              Scan completed in {activeScan.scan_duration}s • {activeScan.files_scanned} files • {activeScan.total_findings} findings • Score: {activeScan.security_score}/100
            </div>
          )}
        </div>
      )}
    </div>
  );
}
