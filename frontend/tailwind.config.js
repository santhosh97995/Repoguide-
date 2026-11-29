/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,jsx}'],
  theme: {
    extend: {
      colors: {
        bgPrimary: '#080B12',
        bgSecondary: '#111827',
        surface: '#161D2B',
        accent: '#38BDF8',
        ok: '#22C55E',
        warn: '#FACC15',
        crit: '#EF4444',
      },
    },
  },
  plugins: [],
}
