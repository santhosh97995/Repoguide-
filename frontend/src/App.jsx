import React, { useState } from 'react';
import Sidebar from './components/Sidebar';
import OverviewPage from './pages/OverviewPage';
import ScannerPage from './pages/ScannerPage';
import FindingsViewPage from './pages/FindingsViewPage';
import DependenciesPage from './pages/DependenciesPage';
import ReportsPage from './pages/ReportsPage';
import HistoryPage from './pages/HistoryPage';
import SettingsPage from './pages/SettingsPage';

export default function App() {
  const [active, setActive] = useState('overview');
  const [collapsed, setCollapsed] = useState(false);
  const [selectedScanId, setSelectedScanId] = useState(null);

  const handleScanComplete = (id) => {
    setSelectedScanId(id);
    setActive('overview');
  };

  return (
    <div className="min-h-screen bg-[#080B12] text-[#F8FAFC] flex">
      <Sidebar active={active} setActive={setActive} collapsed={collapsed} setCollapsed={setCollapsed} />
      <main className="flex-1 p-6 overflow-y-auto">
        {active === 'overview' && <OverviewPage onOpenScanner={() => setActive('scanner')} />}
        {active === 'scanner' && <ScannerPage onScanComplete={handleScanComplete} />}
        {active === 'secrets' && (
          <FindingsViewPage
            category="secret"
            title="Secret Detection Engine"
            subtitle="Regex & entropy-based credential detection with automatic value masking."
            scanId={selectedScanId}
          />
        )}
        {active === 'code' && (
          <FindingsViewPage
            category="code_analysis"
            title="Static Code Analysis (AST + Bandit)"
            subtitle="Detects unsafe eval/exec, shell=True, pickle, weak crypto, SQL f-strings, and SSL bypass."
            scanId={selectedScanId}
          />
        )}
        {active === 'deps' && <DependenciesPage scanId={selectedScanId} />}
        {active === 'config' && (
          <FindingsViewPage
            category="configuration"
            title="Configuration Security Audit"
            subtitle="Audits .gitignore, .env files, Dockerfiles, CORS settings, and Git-tracked sensitive files."
            scanId={selectedScanId}
          />
        )}
        {active === 'git' && (
          <FindingsViewPage
            category="git_history"
            title="Git Commit History Analyzer"
            subtitle="Read-only inspection of past commits for historical secret exposure."
            scanId={selectedScanId}
          />
        )}
        {active === 'reports' && <ReportsPage />}
        {active === 'history' && <HistoryPage onSelectScan={(id) => { setSelectedScanId(id); setActive('secrets'); }} />}
        {active === 'settings' && <SettingsPage />}
      </main>
    </div>
  );
}
