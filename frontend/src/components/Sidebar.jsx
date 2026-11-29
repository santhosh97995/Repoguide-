import React from 'react';
import {
  ChevronLeft,
  ChevronRight,
  Code2,
  FileCheck2,
  FileText,
  GitBranch,
  History,
  KeyRound,
  LayoutDashboard,
  PackageSearch,
  ScanSearch,
  Settings,
} from 'lucide-react';
import Logo from './Logo';

const NAV = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard },
  { id: 'scanner', label: 'Repository Scanner', icon: ScanSearch },
  { id: 'secrets', label: 'Secret Detection', icon: KeyRound },
  { id: 'code', label: 'Code Analysis', icon: Code2 },
  { id: 'deps', label: 'Dependency Scanner', icon: PackageSearch },
  { id: 'config', label: 'Configuration Audit', icon: FileCheck2 },
  { id: 'git', label: 'Git History', icon: GitBranch },
  { id: 'reports', label: 'Security Reports', icon: FileText },
  { id: 'history', label: 'Scan History', icon: History },
  { id: 'settings', label: 'Settings', icon: Settings },
];

export default function Sidebar({ active, setActive, collapsed, setCollapsed }) {
  return (
    <aside className={`${collapsed ? 'w-16' : 'w-64'} bg-[#111827] border-r border-slate-800 flex flex-col justify-between min-h-screen transition-all duration-200 shrink-0`}>
      <div className="p-3">
        <div className="flex items-center justify-between mb-6 px-1">
          <Logo collapsed={collapsed} />
          <button
            onClick={() => setCollapsed(!collapsed)}
            className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800"
            title="Toggle sidebar"
          >
            {collapsed ? <ChevronRight className="w-4 h-4" /> : <ChevronLeft className="w-4 h-4" />}
          </button>
        </div>

        <nav className="space-y-1">
          {NAV.map(({ id, label, icon: Icon }) => {
            const isAct = active === id;
            return (
              <button
                key={id}
                onClick={() => setActive(id)}
                title={label}
                className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-lg text-xs font-medium transition ${
                  isAct
                    ? 'bg-[#38BDF8]/15 text-[#38BDF8] border border-[#38BDF8]/30'
                    : 'text-slate-400 hover:text-[#F8FAFC] hover:bg-[#161D2B]'
                }`}
              >
                <Icon className="w-4 h-4 shrink-0" />
                {!collapsed && <span className="truncate">{label}</span>}
              </button>
            );
          })}
        </nav>
      </div>

      {!collapsed && (
        <div className="p-3 m-3 rounded-lg bg-[#161D2B] border border-slate-800 text-[11px] text-slate-400">
          <div className="font-semibold text-slate-200">Local Security Engine</div>
          <div className="mt-0.5">Static AST + Regex + Bandit</div>
        </div>
      )}
    </aside>
  );
}
