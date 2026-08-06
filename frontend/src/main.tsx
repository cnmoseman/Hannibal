import React from 'react'
import ReactDOM from 'react-dom/client'
import App from './App'
import './styles/index.css'
import { installGreekify } from './greekify'

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>
)

// Restyle UI chrome into the brand cipher (display-only; skips data/inputs/output).
installGreekify()

// Console breadcrumb — a wink for the curious who open DevTools. The old war-code
// (Konami: ↑↑↓↓←→←→ B A) unlocks the hidden beige mode in Settings → Appearance.
try {
  console.log(
    '%c ĦΔΠΠΙΒΔŁ %c Hannibal ad portas. Some gates open only to those who know the old war-code:\n  ↑ ↑ ↓ ↓ ← → ← → B A',
    'background:#e2503f;color:#150a0d;font-weight:700;padding:2px 8px;border-radius:3px;font-family:serif',
    'color:#e6b24a;font-weight:600',
  )
} catch { /* no console — ignore */ }
