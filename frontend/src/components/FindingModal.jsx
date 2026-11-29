import React from 'react';
import { Check, Copy, ShieldAlert, X } from 'lucide-react';
import SeverityBadge from './SeverityBadge';

export default function FindingModal({ finding, onClose, onStatusChange }) {
  const [copied, setCopied] = React.useState(false);
  if (!finding) return null;

  const rec = finding.recommendation || {};
  const copyExample = () => {
    if (!rec.example) return;
    navigator.clipboard.writeText(rec.example);
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  };

  return (
    <div className="fixed inset-0 z-50 bg-black/75 flex items-center justify-center p-4">
      <div className="w-full max-w-2xl bg-[#111827] border border-slate-700 rounded-xl p-6 space-y-4 max-h-[90vh] overflow-y-auto">
        <div className="flex items-start justify-between gap-4">
          <div className="flex items-center gap-2.5">
            <ShieldAlert className="w-5 h-5 text-[#38BDF8]" />
            <div>
              <h3 className="text-base font-bold text-[#F8FAFC]">{finding.rule_id} — {finding.description}</h3>
              <p className="text-xs text-slate-400 mt-0.5">{finding.file_path} : Line {finding.line_number}</p>
            </div>
          </div>
          <button onClick={onClose} className="text-slate-400 hover:text-white"><X className="w-5 h-5" /></button>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs">
          <SeverityBadge severity={finding.severity} />
          <span className="px-2.5 py-0.5 rounded bg-[#161D2B] border border-slate-700 text-slate-300">Confidence: {finding.confidence}</span>
          <span className="px-2.5 py-0.5 rounded bg-[#161D2B] border border-slate-700 text-slate-300">Status: {finding.status}</span>
        </div>

        {finding.masked_evidence && (
          <div>
            <div className="text-xs font-semibold text-slate-400 mb-1">Masked Evidence</div>
            <pre className="p-3 rounded-lg bg-[#080B12] border border-slate-800 text-xs text-amber-300 overflow-x-auto">{finding.masked_evidence}</pre>
          </div>
        )}

        <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
          <div className="p-3 rounded-lg bg-[#161D2B] border border-slate-800">
            <div className="font-semibold text-[#38BDF8] mb-1">What Happened?</div>
            <p className="text-slate-300">{rec.what || finding.description}</p>
          </div>
          <div className="p-3 rounded-lg bg-[#161D2B] border border-slate-800">
            <div className="font-semibold text-[#FACC15] mb-1">Why Is It a Risk?</div>
            <p className="text-slate-300">{rec.why || 'Potential security exposure.'}</p>
          </div>
          <div className="p-3 rounded-lg bg-[#161D2B] border border-slate-800">
            <div className="font-semibold text-[#22C55E] mb-1">How to Fix</div>
            <p className="text-slate-300">{rec.fix || 'Follow secure coding guidelines.'}</p>
          </div>
          <div className="p-3 rounded-lg bg-[#161D2B] border border-slate-800">
            <div className="font-semibold text-slate-200 mb-1">Prevention</div>
            <p className="text-slate-300">{rec.prevent || 'Add automated pre-commit checks.'}</p>
          </div>
        </div>

        {rec.example && (
          <div>
            <div className="flex items-center justify-between mb-1">
              <span className="text-xs font-semibold text-slate-400">Secure Example</span>
              <button onClick={copyExample} className="inline-flex items-center gap-1 text-xs text-[#38BDF8] hover:underline">
                {copied ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                {copied ? 'Copied' : 'Copy Fix'}
              </button>
            </div>
            <pre className="p-3 rounded-lg bg-[#080B12] border border-slate-800 text-xs text-emerald-300 overflow-x-auto">{rec.example}</pre>
          </div>
        )}

        <div className="flex flex-wrap justify-end gap-2 pt-2 border-t border-slate-800">
          <button
            onClick={() => onStatusChange(finding.id, 'false_positive')}
            className="px-3 py-1.5 rounded-lg text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-200"
          >
            Mark False Positive
          </button>
          <button
            onClick={() => onStatusChange(finding.id, 'resolved')}
            className="px-3 py-1.5 rounded-lg text-xs font-medium bg-[#22C55E]/20 hover:bg-[#22C55E]/30 text-[#22C55E] border border-[#22C55E]/40"
          >
            Mark Resolved
          </button>
        </div>
      </div>
    </div>
  );
}
