import React from 'react';

const STYLES = {
  Critical: 'bg-[#EF4444]/15 text-[#EF4444] border-[#EF4444]/40',
  High: 'bg-orange-500/15 text-orange-400 border-orange-500/40',
  Medium: 'bg-[#FACC15]/15 text-[#FACC15] border-[#FACC15]/40',
  Low: 'bg-[#38BDF8]/15 text-[#38BDF8] border-[#38BDF8]/40',
};

export default function SeverityBadge({ severity }) {
  return (
    <span className={`px-2.5 py-0.5 rounded-full text-[11px] font-semibold border ${STYLES[severity] || STYLES.Low}`}>
      {severity}
    </span>
  );
}
