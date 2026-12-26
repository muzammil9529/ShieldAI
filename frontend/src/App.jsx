import { useCallback, useEffect, useState } from 'react'
import DashboardHistory from './components/DashboardHistory.jsx'
import DeepfakeAnalyzer from './components/DeepfakeAnalyzer.jsx'
import ScamAnalyzer from './components/ScamAnalyzer.jsx'
import UrlScanner from './components/UrlScanner.jsx'

const API_HEALTH_URL = (import.meta.env.VITE_API_URL || 'http://localhost:8000').replace(/\/$/, '') + '/api/health'

const TABS = [
  {
    id: 'url-scanner',
    label: 'URL Scanner',
    description:
      'Analyze suspicious links for phishing patterns, redirects, domain reputation, and malicious indicators.',
    badge: 'Module 01',
  },
  {
    id: 'scam-analyzer',
    label: 'Scam & Screenshot Analyzer',
    description:
      'Inspect suspicious messages, emails, and screenshots for social engineering tactics and impersonation signals.',
    badge: 'Module 02',
  },
  {
    id: 'media-verifier',
    label: 'Media Verifier',
    description:
      'Evaluate images, audio, and video clips for synthetic media manipulation, deepfake artifacts, and provenance.',
    badge: 'Module 03',
  },
  {
    id: 'dashboard-history',
    label: 'Dashboard & History',
    description:
      'Live threat metrics, module breakdowns, and persistent scan history stored locally in SQLite.',
    badge: 'Telemetry',
  },
]

function ShieldIcon({ className = 'h-6 w-6' }) {
  return (
    <svg
      className={className}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.8"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
      <path d="M9 12l2 2 4-4" />
    </svg>
  )
}

function StatusBadge({ status, onRetry }) {
  const isConnected = status === 'connected'
  const isChecking = status === 'checking'

  const containerClass = isConnected
    ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
    : isChecking
      ? 'border-slate-700 bg-slate-800/80 text-slate-300'
      : 'border-red-500/30 bg-red-500/10 text-red-300'

  const dotClass = isConnected
    ? 'bg-emerald-400 animate-pulse shadow-[0_0_8px_rgba(52,211,153,0.85)]'
    : isChecking
      ? 'bg-slate-400 animate-pulse'
      : 'bg-red-400 shadow-[0_0_8px_rgba(248,113,113,0.75)]'

  const label = isConnected
    ? 'AI Engine: Online'
    : isChecking
      ? 'Checking Engine...'
      : 'Backend Offline'

  return (
    <button
      type="button"
      onClick={onRetry}
      title="Click to re-check backend health status"
      className={`inline-flex cursor-pointer items-center gap-2 rounded-full border px-3 py-1.5 text-xs font-medium tracking-wide transition-colors hover:brightness-110 ${containerClass}`}
    >
      <span className={`h-2 w-2 rounded-full ${dotClass}`} />
      <span>{label}</span>
    </button>
  )
}

export default function App() {
  const [activeTabId, setActiveTabId] = useState(TABS[0].id)
  const [apiStatus, setApiStatus] = useState('checking')

  const checkHealth = useCallback(async () => {
    setApiStatus('checking')
    try {
      const response = await fetch(API_HEALTH_URL, {
        method: 'GET',
        headers: { Accept: 'application/json' },
      })
      if (!response.ok) {
        setApiStatus('offline')
        return
      }
      const data = await response.json()
      setApiStatus(data?.status === 'ok' ? 'connected' : 'offline')
    } catch {
      setApiStatus('offline')
    }
  }, [])

  useEffect(() => {
    checkHealth()
    const intervalId = window.setInterval(checkHealth, 15000)
    return () => window.clearInterval(intervalId)
  }, [checkHealth])

  const activeTab = TABS.find((tab) => tab.id === activeTabId) ?? TABS[0]

  return (
    <div className="flex min-h-screen flex-col bg-slate-950 text-slate-100">
      <div className="pointer-events-none fixed inset-0 bg-[radial-gradient(circle_at_top,rgba(6,182,212,0.08),transparent_45%)]" />

      <header className="relative border-b border-slate-800/90 bg-slate-950/80 backdrop-blur">
        <div className="mx-auto flex max-w-6xl items-center justify-between px-6 py-4">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-cyan-500/30 bg-cyan-500/10 text-cyan-400">
              <ShieldIcon className="h-5 w-5" />
            </div>
            <div>
              <h1 className="text-lg font-semibold tracking-tight text-white">
                ShieldAI
              </h1>
              <p className="text-xs text-slate-400">
                Multimodal Scam, Phishing &amp; Synthetic Media Threat Analyzer
              </p>
            </div>
          </div>

          <StatusBadge status={apiStatus} onRetry={checkHealth} />
        </div>
      </header>

      <main className="relative mx-auto w-full max-w-6xl flex-1 px-6 py-8">
        <nav
          aria-label="Analysis modules"
          className="flex flex-wrap gap-2 border-b border-slate-800 pb-4"
        >
          {TABS.map((tab) => {
            const isActive = tab.id === activeTabId
            return (
              <button
                key={tab.id}
                type="button"
                role="tab"
                aria-selected={isActive}
                onClick={() => setActiveTabId(tab.id)}
                className={`cursor-pointer rounded-lg border px-4 py-2 text-sm font-medium transition-all ${
                  isActive
                    ? 'border-cyan-500/40 bg-cyan-500/15 text-cyan-200 shadow-sm'
                    : 'border-slate-800 bg-slate-900/60 text-slate-400 hover:border-slate-700 hover:text-slate-200'
                }`}
              >
                {tab.label}
              </button>
            )
          })}
        </nav>

        <section
          role="tabpanel"
          className="mt-8 rounded-2xl border border-slate-800 bg-slate-900/60 p-6 shadow-xl shadow-black/20 sm:p-8"
        >
          {activeTab.id === 'url-scanner' ? (
            <UrlScanner />
          ) : activeTab.id === 'scam-analyzer' ? (
            <ScamAnalyzer />
          ) : activeTab.id === 'media-verifier' ? (
            <DeepfakeAnalyzer />
          ) : (
            <DashboardHistory />
          )}
        </section>
      </main>

      <footer className="relative border-t border-slate-800/80 bg-slate-950/80 py-4">
        <div className="mx-auto max-w-6xl px-6 text-center text-xs tracking-wide text-slate-500">
          ShieldAI &middot; Multimodal Threat Analyzer &middot; Built by Shaikh
          Muzammil Hashmi
        </div>
      </footer>
    </div>
  )
}

