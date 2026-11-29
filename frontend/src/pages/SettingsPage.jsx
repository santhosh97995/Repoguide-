import React, { useEffect, useState } from 'react';
import { Save } from 'lucide-react';
import { getSettings, updateSetting } from '../services/api';

export default function SettingsPage() {
  const [gitLimit, setGitLimit] = useState('10');
  const [saved, setSaved] = useState(false);

  useEffect(() => {
    getSettings().then((s) => {
      if (s.git_commit_limit) setGitLimit(s.git_commit_limit);
    }).catch(() => {});
  }, []);

  const save = async (e) => {
    e.preventDefault();
    await updateSetting('git_commit_limit', gitLimit);
    setSaved(true);
    setTimeout(() => setSaved(false), 1800);
  };

  return (
    <div className="rg-card rounded-xl p-6 max-w-xl space-y-4">
      <h2 className="text-base font-bold text-white">RepoGuard Scanner Settings</h2>
      <p className="text-xs text-slate-400">Configure resource limits and scanning defaults stored locally in SQLite.</p>
      <form onSubmit={save} className="space-y-4">
        <div>
          <label className="block text-xs text-slate-400 mb-1">Default Git History Commit Limit</label>
          <input
            type="number"
            min="1"
            max="25"
            value={gitLimit}
            onChange={(e) => setGitLimit(e.target.value)}
            className="w-full px-3 py-2 rounded-lg bg-[#080B12] border border-slate-700 text-sm text-white"
          />
        </div>
        <button type="submit" className="px-4 py-2 rounded-lg bg-[#38BDF8] text-[#080B12] text-xs font-bold inline-flex items-center gap-2">
          <Save className="w-3.5 h-3.5" /> Save Settings
        </button>
        {saved && <span className="ml-3 text-xs text-[#22C55E]">Saved!</span>}
      </form>
    </div>
  );
}
