import React from 'react';

export default function Logo({ collapsed = false }) {
  return (
    <div className="flex items-center gap-3">
      <div className="w-9 h-9 rounded-lg bg-[#161D2B] border border-[#38BDF8]/40 flex items-center justify-center shrink-0">
        <svg width="22" height="22" viewBox="0 0 24 24" fill="none" aria-hidden="true">
          <path
            d="M12 2L4 5.5V11.5C4 16.8 7.4 21.4 12 22.8C16.6 21.4 20 16.8 20 11.5V5.5L12 2Z"
            stroke="#38BDF8"
            strokeWidth="1.8"
            fill="#0F172A"
          />
          <path d="M9.5 9.5L7.5 11.5L9.5 13.5" stroke="#38BDF8" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" />
          <path d="M14.5 9.5L16.5 11.5L14.5 13.5" stroke="#38BDF8" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" />
          <path d="M12.6 8.5L11.4 14.5" stroke="#22C55E" strokeWidth="1.5" strokeLinecap="round" />
        </svg>
      </div>
      {!collapsed && (
        <div>
          <div className="text-sm font-bold tracking-tight text-[#F8FAFC]">RepoGuard</div>
          <div className="text-[11px] text-[#38BDF8] font-medium">Scan. Detect. Protect.</div>
        </div>
      )}
    </div>
  );
}
