import { useCallback, useEffect, useState } from 'react'
import { exportForensicReport } from '../utils/exportReport.js'

const API_HISTORY_URL = (import.meta.env.VITE_API_URL || 'http://localhost:8000').replace(/\/$/, '') + '/api/history'
const API_STATS_URL = (import.meta.env.VITE_API_URL || 'http://localhost:8000').replace(/\/$/, '') + '/api/history/stats'

const MODULE_FILTERS = [
  { id: 'all', label: 'All' },
  { id: 'scam', label: 'Scam' },
  { id: 'url', label: 'URL' },
  { id: 'deepfake', label: 'Deepfake' },
]

const VERDICT_FILTERS = [
  { id: 'all', label: 'All' },
  { id: 'HIGH RISK', label: 'HIGH RISK' },
  { id: 'SUSPICIOUS', label: 'SUSPICIOUS' },
  { id: 'SAFE', label: 'SAFE' },
]

function getVerdictBadgeClass(verdict) {
  if (verdict === 'HIGH RISK') {
    return 'border-red-500/40 bg-red-500/15 text-red-300'
  }
  if (verdict === 'SUSPICIOUS') {
    return 'border-amber-500/40 bg-amber-500/15 text-amber-300'
  }
  return 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300'
}

function getScoreTextClass(score) {
  if (score >= 66) return 'text-red-400'
  if (score >= 31) return 'text-amber-300'
  return 'text-emerald-300'
}

function getModuleMeta(moduleName) {
  switch (moduleName) {
    case 'scam':
      return {
        label: 'Scam / SMS',
        short: 'SCAM',
        className: 'border-violet-500/35 bg-violet-500/15 text-violet-300',
        bar: 'bg-violet-400',
      }
    case 'url':
      return {
        label: 'URL Phishing',
        short: 'URL',
        className: 'border-cyan-500/35 bg-cyan-500/15 text-cyan-300',
        bar: 'bg-cyan-400',
      }
    default:
      return {
        label: 'Deepfake Media',
        short: 'DEEPFAKE',
        className: 'border-sky-500/35 bg-sky-500/15 text-sky-300',
        bar: 'bg-sky-400',
      }
  }
}

function formatTimestamp(isoString) {
  if (!isoString) return 'â€”'
  const date = new Date(isoString)
  if (Number.isNaN(date.getTime())) return isoString
  return date.toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  })
}

function RefreshIcon({ className = 'h-4 w-4', spin = false }) {
  return (
    <svg
      className={`${className} ${spin ? 'animate-spin' : ''}`}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="2"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <path d="M21 12a9 9 0 11-2.64-6.36" />
      <polyline points="21 3 21 9 15 9" />
    </svg>
  )
}

function TrashIcon({ className = 'h-4 w-4' }) {
  return (
    <svg
      className={className}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.9"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <polyline points="3 6 5 6 21 6" />
      <path d="M19 6l-1 14a2 2 0 01-2 2H8a2 2 0 01-2-2L5 6" />
      <path d="M10 11v6" />
      <path d="M14 11v6" />
      <path d="M9 6V4a1 1 0 011-1h4a1 1 0 011 1v2" />
    </svg>
  )
}

function ChevronIcon({ className = 'h-4 w-4', open = false }) {
  return (
    <svg
      className={`${className} transition-transform ${open ? 'rotate-180' : ''}`}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="2"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <polyline points="6 9 12 15 18 9" />
    </svg>
  )
}

function AlertIcon({ className = 'h-4 w-4' }) {
  return (
    <svg
      className={className}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="2"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <path d="M12 9v4" />
      <path d="M12 17h.01" />
      <path d="M10.29 3.86L1.82 18a2 2 0 001.71 3h16.94a2 2 0 001.71-3L13.71 3.86a2 2 0 00-3.42 0z" />
    </svg>
  )
}

function CheckIcon({ className = 'h-4 w-4' }) {
  return (
    <svg
      className={className}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="2"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <path d="M20 6L9 17l-5-5" />
    </svg>
  )
}

const EMPTY_STATS = {
  total_scans: 0,
  high_risk_count: 0,
  suspicious_count: 0,
  safe_count: 0,
  avg_risk_score: 0,
  by_module: { scam: 0, url: 0, deepfake: 0 },
}

export default function DashboardHistory() {
  const [stats, setStats] = useState(EMPTY_STATS)
  const [items, setItems] = useState([])
  const [moduleFilter, setModuleFilter] = useState('all')
  const [verdictFilter, setVerdictFilter] = useState('all')
  const [searchInput, setSearchInput] = useState('')
  const [debouncedQuery, setDebouncedQuery] = useState('')
  const [expandedId, setExpandedId] = useState(null)
  const [isLoading, setIsLoading] = useState(true)
  const [isRefreshing, setIsRefreshing] = useState(false)
  const [deletingId, setDeletingId] = useState(null)
  const [confirmClear, setConfirmClear] = useState(false)
  const [isClearing, setIsClearing] = useState(false)
  const [error, setError] = useState('')

  useEffect(() => {
    const timer = window.setTimeout(() => {
      setDebouncedQuery(searchInput.trim())
    }, 250)
    return () => window.clearTimeout(timer)
  }, [searchInput])

  const fetchData = useCallback(
    async ({ silent = false } = {}) => {
      if (silent) {
        setIsRefreshing(true)
      } else {
        setIsLoading(true)
      }
      setError('')

      try {
        const params = new URLSearchParams()
        if (moduleFilter !== 'all') params.set('module', moduleFilter)
        if (verdictFilter !== 'all') params.set('verdict', verdictFilter)
        if (debouncedQuery) params.set('q', debouncedQuery)
        params.set('limit', '50')

        const [statsRes, historyRes] = await Promise.all([
          fetch(API_STATS_URL, { headers: { Accept: 'application/json' } }),
          fetch(`${API_HISTORY_URL}?${params.toString()}`, {
            headers: { Accept: 'application/json' },
          }),
        ])

        if (!statsRes.ok || !historyRes.ok) {
          throw new Error('Failed to load threat dashboard history from backend.')
        }

        const statsData = await statsRes.json()
        const historyData = await historyRes.json()
        setStats(statsData ?? EMPTY_STATS)
        setItems(Array.isArray(historyData?.items) ? historyData.items : [])
      } catch {
        setError(
          'Cannot load scan history from http://localhost:8000. Make sure the FastAPI backend is running.',
        )
      } finally {
        setIsLoading(false)
        setIsRefreshing(false)
      }
    },
    [moduleFilter, verdictFilter, debouncedQuery],
  )

  useEffect(() => {
    fetchData()
  }, [fetchData])

  async function handleDelete(scanId) {
    setDeletingId(scanId)
    setError('')
    try {
      const response = await fetch(`${API_HISTORY_URL}/${scanId}`, {
        method: 'DELETE',
      })
      if (!response.ok) {
        throw new Error('Failed to delete scan record.')
      }
      if (expandedId === scanId) setExpandedId(null)
      await fetchData({ silent: true })
    } catch {
      setError('Could not delete the selected scan record. Please try again.')
    } finally {
      setDeletingId(null)
    }
  }

  async function handleClearAll() {
    setIsClearing(true)
    setError('')
    try {
      const response = await fetch(API_HISTORY_URL, { method: 'DELETE' })
      if (!response.ok) {
        throw new Error('Failed to clear scan history.')
      }
      setExpandedId(null)
      setConfirmClear(false)
      await fetchData({ silent: true })
    } catch {
      setError('Could not clear scan history. Please try again.')
    } finally {
      setIsClearing(false)
    }
  }

  const totalByModule =
    (stats.by_module?.scam ?? 0) +
    (stats.by_module?.url ?? 0) +
    (stats.by_module?.deepfake ?? 0)

  const moduleEntries = [
    { id: 'scam', count: stats.by_module?.scam ?? 0 },
    { id: 'url', count: stats.by_module?.url ?? 0 },
    { id: 'deepfake', count: stats.by_module?.deepfake ?? 0 },
  ]

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <div>
          <div className="mb-3 inline-flex items-center gap-2 rounded-full border border-cyan-500/30 bg-cyan-500/10 px-3 py-1 font-mono text-[11px] uppercase tracking-wider text-cyan-300">
            <span>Telemetry</span>
            <span className="text-slate-600">/</span>
            <span>SQLite History</span>
          </div>
          <h2 className="text-2xl font-semibold tracking-tight text-white">
            Dashboard &amp; History
          </h2>
          <p className="mt-1.5 max-w-2xl text-sm leading-relaxed text-slate-400">
            Live threat metrics and persistent scan logs across URL Phishing,
            Scam &amp; Screenshot, and Deepfake Media modules.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => fetchData({ silent: true })}
            disabled={isRefreshing || isLoading}
            className="inline-flex cursor-pointer items-center gap-2 rounded-xl border border-slate-700 bg-slate-950/80 px-3.5 py-2 text-xs font-medium text-slate-200 transition-colors hover:border-cyan-500/40 hover:text-cyan-200 disabled:opacity-50"
          >
            <RefreshIcon className="h-3.5 w-3.5" spin={isRefreshing} />
            <span>Refresh</span>
          </button>

          {confirmClear ? (
            <div className="inline-flex items-center gap-1.5 rounded-xl border border-red-500/40 bg-red-500/10 px-2 py-1">
              <span className="px-1.5 text-xs font-medium text-red-200">
                Clear all?
              </span>
              <button
                type="button"
                disabled={isClearing}
                onClick={handleClearAll}
                className="cursor-pointer rounded-lg bg-red-500 px-2.5 py-1 text-xs font-semibold text-white transition-colors hover:bg-red-400 disabled:opacity-50"
              >
                {isClearing ? 'Clearing...' : 'Confirm'}
              </button>
              <button
                type="button"
                disabled={isClearing}
                onClick={() => setConfirmClear(false)}
                className="cursor-pointer rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1 text-xs text-slate-300 transition-colors hover:text-white"
              >
                Cancel
              </button>
            </div>
          ) : (
            <button
              type="button"
              onClick={() => setConfirmClear(true)}
              disabled={stats.total_scans === 0 || isClearing}
              className="inline-flex cursor-pointer items-center gap-2 rounded-xl border border-red-500/30 bg-red-500/10 px-3.5 py-2 text-xs font-medium text-red-300 transition-colors hover:border-red-500/50 hover:bg-red-500/20 disabled:cursor-not-allowed disabled:opacity-40"
            >
              <TrashIcon className="h-3.5 w-3.5" />
              <span>Clear All</span>
            </button>
          )}
        </div>
      </div>

      {error && (
        <div
          role="alert"
          className="flex items-start gap-3 rounded-xl border border-red-500/35 bg-red-500/10 p-4 text-sm text-red-200"
        >
          <AlertIcon className="mt-0.5 h-5 w-5 shrink-0 text-red-400" />
          <div>
            <p className="font-medium text-red-300">Dashboard Error</p>
            <p className="mt-0.5 text-red-200/90">{error}</p>
          </div>
        </div>
      )}

      {/* KPI Summary Cards */}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-2xl border border-slate-800 bg-slate-950/75 p-5">
          <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
            Total Scans
          </p>
          <p className="mt-2 text-3xl font-bold tabular-nums text-white">
            {stats.total_scans}
          </p>
          <p className="mt-1 text-xs text-slate-500">
            {stats.suspicious_count} suspicious logged
          </p>
        </div>

        <div className="rounded-2xl border border-red-500/25 bg-red-500/5 p-5">
          <p className="text-[11px] font-semibold uppercase tracking-wider text-red-300/80">
            High Risk Threats
          </p>
          <p className="mt-2 text-3xl font-bold tabular-nums text-red-400">
            {stats.high_risk_count}
          </p>
          <p className="mt-1 text-xs text-red-200/60">
            Score 66â€“100 alerts
          </p>
        </div>

        <div className="rounded-2xl border border-emerald-500/25 bg-emerald-500/5 p-5">
          <p className="text-[11px] font-semibold uppercase tracking-wider text-emerald-300/80">
            Safe Scans
          </p>
          <p className="mt-2 text-3xl font-bold tabular-nums text-emerald-300">
            {stats.safe_count}
          </p>
          <p className="mt-1 text-xs text-emerald-200/60">
            Score 0â€“30 verified
          </p>
        </div>

        <div className="rounded-2xl border border-slate-800 bg-slate-950/75 p-5">
          <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
            Average Risk Score
          </p>
          <div className="mt-2 flex items-baseline gap-1">
            <span
              className={`text-3xl font-bold tabular-nums ${getScoreTextClass(stats.avg_risk_score)}`}
            >
              {stats.avg_risk_score}
            </span>
            <span className="text-xs font-medium text-slate-500">/ 100</span>
          </div>
          <p className="mt-1 text-xs text-slate-500">
            Across all stored scans
          </p>
        </div>
      </div>

      {/* Module Distribution Strip */}
      <div className="rounded-2xl border border-slate-800 bg-slate-950/70 p-5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
            Module Distribution
          </h3>
          <div className="flex flex-wrap items-center gap-2">
            {moduleEntries.map((entry) => {
              const meta = getModuleMeta(entry.id)
              return (
                <span
                  key={entry.id}
                  className={`inline-flex items-center gap-2 rounded-full border px-3 py-1 text-[11px] font-medium ${meta.className}`}
                >
                  <span>{meta.label}</span>
                  <span className="rounded-full bg-slate-950/60 px-1.5 py-0.5 font-mono text-[10px]">
                    {entry.count}
                  </span>
                </span>
              )
            })}
          </div>
        </div>

        <div className="mt-4 flex h-2.5 w-full overflow-hidden rounded-full bg-slate-800">
          {totalByModule > 0 ? (
            moduleEntries.map((entry) => {
              if (entry.count === 0) return null
              const meta = getModuleMeta(entry.id)
              const pct = (entry.count / totalByModule) * 100
              return (
                <div
                  key={entry.id}
                  className={`h-full transition-all duration-500 ${meta.bar}`}
                  style={{ width: `${pct}%` }}
                  title={`${meta.label}: ${entry.count} (${pct.toFixed(0)}%)`}
                />
              )
            })
          ) : (
            <div className="h-full w-0" />
          )}
        </div>
      </div>

      {/* Search & Filter Bar */}
      <div className="space-y-3 rounded-2xl border border-slate-800 bg-slate-950/70 p-4">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center">
          <input
            type="text"
            value={searchInput}
            onChange={(event) => setSearchInput(event.target.value)}
            placeholder="Search by URL, SMS text, filename, classification, or red flag..."
            aria-label="Search scan history"
            className="w-full rounded-xl border border-slate-700 bg-slate-950/90 px-4 py-2.5 text-sm text-slate-100 placeholder-slate-500 outline-none transition-colors focus:border-cyan-500/70 focus:ring-2 focus:ring-cyan-500/20"
          />
          {searchInput && (
            <button
              type="button"
              onClick={() => setSearchInput('')}
              className="shrink-0 cursor-pointer rounded-xl border border-slate-700 bg-slate-900 px-3 py-2 text-xs text-slate-300 transition-colors hover:text-white"
            >
              Clear
            </button>
          )}
        </div>

        <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="mr-1 text-[11px] font-medium uppercase tracking-wider text-slate-500">
              Module:
            </span>
            {MODULE_FILTERS.map((filter) => {
              const active = moduleFilter === filter.id
              return (
                <button
                  key={filter.id}
                  type="button"
                  onClick={() => setModuleFilter(filter.id)}
                  className={`cursor-pointer rounded-full border px-3 py-1 text-[11px] font-medium transition-colors ${
                    active
                      ? 'border-cyan-500/40 bg-cyan-500/15 text-cyan-200'
                      : 'border-slate-700/80 bg-slate-900/70 text-slate-400 hover:border-slate-600 hover:text-slate-200'
                  }`}
                >
                  {filter.label}
                </button>
              )
            })}
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            <span className="mr-1 text-[11px] font-medium uppercase tracking-wider text-slate-500">
              Verdict:
            </span>
            {VERDICT_FILTERS.map((filter) => {
              const active = verdictFilter === filter.id
              return (
                <button
                  key={filter.id}
                  type="button"
                  onClick={() => setVerdictFilter(filter.id)}
                  className={`cursor-pointer rounded-full border px-3 py-1 text-[11px] font-medium transition-colors ${
                    active
                      ? 'border-cyan-500/40 bg-cyan-500/15 text-cyan-200'
                      : 'border-slate-700/80 bg-slate-900/70 text-slate-400 hover:border-slate-600 hover:text-slate-200'
                  }`}
                >
                  {filter.label}
                </button>
              )
            })}
          </div>
        </div>
      </div>

      {/* Scan History List */}
      <div className="overflow-hidden rounded-2xl border border-slate-800 bg-slate-950/70">
        <div className="flex items-center justify-between border-b border-slate-800 px-5 py-3.5">
          <h3 className="text-sm font-semibold text-white">Scan History</h3>
          <span className="rounded-full border border-slate-700 bg-slate-900 px-2.5 py-0.5 font-mono text-[11px] text-slate-400">
            {items.length} shown
          </span>
        </div>

        {isLoading ? (
          <div className="p-10 text-center text-sm text-slate-400">
            Loading scan history...
          </div>
        ) : items.length === 0 ? (
          <div className="p-10 text-center">
            <p className="text-sm font-medium text-slate-300">
              No scan records found
            </p>
            <p className="mt-1 text-xs text-slate-500">
              {stats.total_scans === 0
                ? 'Run a scan in URL Scanner, Scam & Screenshot Analyzer, or Media Verifier to populate history.'
                : 'Try adjusting your search query or filter pills.'}
            </p>
          </div>
        ) : (
          <ul className="divide-y divide-slate-800/80">
            {items.map((item) => {
              const modMeta = getModuleMeta(item.module)
              const isOpen = expandedId === item.id
              const flags = Array.isArray(item.red_flags) ? item.red_flags : []

              return (
                <li key={item.id} className="transition-colors hover:bg-slate-900/35">
                  <div className="flex flex-col gap-3 px-5 py-4 lg:flex-row lg:items-center lg:justify-between">
                    <div className="min-w-0 flex-1 space-y-1.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <span
                          className={`inline-flex rounded-full border px-2 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wide ${modMeta.className}`}
                        >
                          {modMeta.short}
                        </span>
                        <span
                          className={`inline-flex rounded-full border px-2.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide ${getVerdictBadgeClass(item.verdict)}`}
                        >
                          {item.verdict}
                        </span>
                        <span className="text-xs font-medium text-slate-300">
                          {item.classification}
                        </span>
                        <span className="font-mono text-[11px] text-slate-500">
                          {formatTimestamp(item.created_at)}
                        </span>
                      </div>
                      <p className="truncate font-mono text-xs text-slate-300">
                        {item.input_summary}
                      </p>
                    </div>

                    <div className="flex shrink-0 items-center gap-3">
                      <div className="text-right">
                        <span
                          className={`text-lg font-bold tabular-nums ${getScoreTextClass(item.risk_score)}`}
                        >
                          {item.risk_score}
                        </span>
                        <span className="text-[11px] text-slate-500"> /100</span>
                      </div>

                      <button
                        type="button"
                        onClick={() => setExpandedId(isOpen ? null : item.id)}
                        className="inline-flex cursor-pointer items-center gap-1 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-300 transition-colors hover:border-cyan-500/40 hover:text-cyan-200"
                      >
                        <span>{isOpen ? 'Hide' : 'Details'}</span>
                        <ChevronIcon className="h-3.5 w-3.5" open={isOpen} />
                      </button>

                      <button
                        type="button"
                        disabled={deletingId === item.id}
                        onClick={() => handleDelete(item.id)}
                        title="Delete scan record"
                        className="inline-flex h-8 w-8 cursor-pointer items-center justify-center rounded-lg border border-slate-700 bg-slate-900 text-slate-400 transition-colors hover:border-red-500/40 hover:bg-red-500/10 hover:text-red-300 disabled:opacity-50"
                      >
                        <TrashIcon className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  </div>

                  {isOpen && (
                    <div className="border-t border-slate-800/70 bg-slate-950/90 px-5 py-4 space-y-4">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-mono text-[11px] text-slate-500">
                          Record #{item.id}
                        </span>
                        <button
                          type="button"
                          onClick={() =>
                            exportForensicReport({
                              reportId: `SA-${item.id}`,
                              timestamp: item.created_at,
                              module: item.module,
                              target: item.input_summary,
                              risk_score: item.risk_score,
                              verdict: item.verdict,
                              classification: item.classification,
                              summary: item.summary,
                              redFlags: flags,
                              recommendedActions:
                                item.details?.recommended_actions || [],
                              details: item.details || {},
                            })
                          }
                          className="inline-flex cursor-pointer items-center gap-1.5 rounded-full border border-cyan-500/35 bg-cyan-500/10 px-3 py-1 text-[11px] font-medium text-cyan-200 transition-colors hover:border-cyan-400/60 hover:bg-cyan-500/20"
                        >
                          Export PDF Report
                        </button>
                      </div>

                      <div>
                        <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                          Input Preview
                        </p>
                        <p className="mt-1 break-words rounded-lg border border-slate-800 bg-slate-900/70 px-3 py-2 font-mono text-xs text-slate-300">
                          {item.input_summary}
                        </p>
                      </div>

                      <div>
                        <p className="text-[10px] font-semibold uppercase tracking-wider text-cyan-300/90">
                          AI Threat Summary
                        </p>
                        <p className="mt-1 text-sm leading-relaxed text-slate-300">
                          {item.summary || 'No summary saved.'}
                        </p>
                      </div>

                      <div>
                        <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                          Detected Red Flags ({flags.length})
                        </p>
                        {flags.length === 0 ? (
                          <div className="mt-2 inline-flex items-center gap-2 rounded-lg border border-emerald-500/25 bg-emerald-500/10 px-3 py-1.5 text-xs text-emerald-200">
                            <CheckIcon className="h-3.5 w-3.5 text-emerald-400" />
                            <span>No red flags recorded.</span>
                          </div>
                        ) : (
                          <ul className="mt-2 space-y-1.5">
                            {flags.map((flag, idx) => (
                              <li
                                key={`${item.id}-flag-${idx}`}
                                className="flex items-start gap-2 rounded-lg border border-red-500/20 bg-red-500/5 px-3 py-2 text-xs text-red-100/90"
                              >
                                <AlertIcon className="mt-0.5 h-3.5 w-3.5 shrink-0 text-red-400" />
                                <span>{flag}</span>
                              </li>
                            ))}
                          </ul>
                        )}
                      </div>
                    </div>
                  )}
                </li>
              )
            })}
          </ul>
        )}
      </div>
    </div>
  )
}

