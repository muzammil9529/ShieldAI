import { useState } from 'react'
import { exportForensicReport } from '../utils/exportReport.js'

const API_SCAN_URL = (import.meta.env.VITE_API_URL || 'http://localhost:8000').replace(/\/$/, '') + '/api/scan/url'

const SAMPLE_URLS = [
  {
    label: 'Google (Safe)',
    url: 'https://www.google.com',
  },
  {
    label: 'SBI KYC Phish (High Risk)',
    url: 'http://sbi-kyc-update-verify.xyz/login',
  },
  {
    label: 'Raw IP PayPal (Suspicious)',
    url: 'http://192.168.1.10/paypal-secure-verify',
  },
]

function getVerdictStyles(verdict) {
  if (verdict === 'High Risk') {
    return {
      badge: 'border-red-500/40 bg-red-500/15 text-red-300',
      bar: 'bg-red-500 shadow-[0_0_12px_rgba(239,68,68,0.5)]',
      scoreText: 'text-red-400',
      ring: 'border-red-500/30',
    }
  }
  if (verdict === 'Suspicious') {
    return {
      badge: 'border-amber-500/40 bg-amber-500/15 text-amber-300',
      bar: 'bg-amber-400 shadow-[0_0_12px_rgba(251,191,36,0.45)]',
      scoreText: 'text-amber-300',
      ring: 'border-amber-500/30',
    }
  }
  return {
    badge: 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300',
    bar: 'bg-emerald-400 shadow-[0_0_12px_rgba(52,211,153,0.45)]',
    scoreText: 'text-emerald-300',
    ring: 'border-emerald-500/30',
  }
}

function getCheckBadgeClass(status) {
  if (status === 'fail') {
    return 'border-red-500/35 bg-red-500/15 text-red-300'
  }
  if (status === 'warning') {
    return 'border-amber-500/35 bg-amber-500/15 text-amber-300'
  }
  return 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
}

function getVtStatusBadge(status) {
  switch (status) {
    case 'completed':
      return {
        label: 'Completed',
        className: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300',
      }
    case 'pending':
      return {
        label: 'Pending Scan',
        className: 'border-cyan-500/30 bg-cyan-500/10 text-cyan-300',
      }
    case 'rate_limited':
      return {
        label: 'Rate Limited',
        className: 'border-amber-500/30 bg-amber-500/10 text-amber-300',
      }
    case 'unconfigured':
      return {
        label: 'Not Configured',
        className: 'border-slate-600 bg-slate-800 text-slate-300',
      }
    default:
      return {
        label: 'Unavailable',
        className: 'border-red-500/30 bg-red-500/10 text-red-300',
      }
  }
}

function formatErrorMessage(detail) {
  if (typeof detail === 'string' && detail.trim()) {
    return detail
  }
  if (Array.isArray(detail) && detail.length > 0) {
    return detail[0]?.msg || 'Invalid URL input.'
  }
  return 'Unable to scan URL. Please check your input and try again.'
}

function SpinnerIcon({ className = 'h-4 w-4' }) {
  return (
    <svg
      className={`animate-spin ${className}`}
      viewBox="0 0 24 24"
      fill="none"
      aria-hidden="true"
    >
      <circle
        className="opacity-25"
        cx="12"
        cy="12"
        r="10"
        stroke="currentColor"
        strokeWidth="3"
      />
      <path
        className="opacity-90"
        fill="currentColor"
        d="M4 12a8 8 0 018-8v3a5 5 0 00-5 5H4z"
      />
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

function SparkIcon({ className = 'h-4 w-4' }) {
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
      <path d="M12 3l1.9 5.8L20 10.7l-6.1 1.9L12 18.5l-1.9-5.9L4 10.7l6.1-1.9L12 3z" />
    </svg>
  )
}

export default function UrlScanner() {
  const [urlInput, setUrlInput] = useState('')
  const [isScanning, setIsScanning] = useState(false)
  const [error, setError] = useState('')
  const [result, setResult] = useState(null)

  async function runScan(targetUrl) {
    const cleaned = targetUrl.trim()
    if (!cleaned) {
      setError('Please enter a URL to scan.')
      setResult(null)
      return
    }

    setError('')
    setIsScanning(true)

    try {
      const response = await fetch(API_SCAN_URL, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json',
        },
        body: JSON.stringify({ url: cleaned }),
      })

      const data = await response.json().catch(() => null)
      if (!response.ok) {
        setResult(null)
        setError(formatErrorMessage(data?.detail))
        return
      }

      setResult(data)
    } catch {
      setResult(null)
      setError(
        'Cannot reach the ShieldAI backend at http://localhost:8000. Make sure the FastAPI server is running.',
      )
    } finally {
      setIsScanning(false)
    }
  }

  function handleSubmit(event) {
    event.preventDefault()
    runScan(urlInput)
  }

  function handleSampleClick(sampleUrl) {
    setUrlInput(sampleUrl)
    runScan(sampleUrl)
  }

  const verdictStyles = result ? getVerdictStyles(result.verdict) : null
  const vtBadge = result ? getVtStatusBadge(result.virustotal?.status) : null
  const redirected = result && result.final_url !== result.url

  return (
    <div className="space-y-6">
      <div>
        <div className="mb-3 inline-flex items-center gap-2 rounded-full border border-cyan-500/30 bg-cyan-500/10 px-3 py-1 font-mono text-[11px] uppercase tracking-wider text-cyan-300">
          <span>Module 01</span>
          <span className="text-slate-600">/</span>
          <span>Live Analysis</span>
        </div>
        <h2 className="text-2xl font-semibold tracking-tight text-white">
          Phishing URL Scanner
        </h2>
        <p className="mt-1.5 max-w-2xl text-sm leading-relaxed text-slate-400">
          4-layer threat inspection combining lexical phishing heuristics, safe
          redirect tracing, VirusTotal v3 reputation lookups, and Gemini AI
          explanations.
        </p>
      </div>

      <form onSubmit={handleSubmit} className="space-y-3">
        <div className="flex flex-col gap-3 sm:flex-row">
          <div className="relative flex-1">
            <input
              type="text"
              value={urlInput}
              onChange={(event) => setUrlInput(event.target.value)}
              placeholder="https://example.com/login or suspicious link..."
              aria-label="URL to scan"
              disabled={isScanning}
              className="w-full rounded-xl border border-slate-700 bg-slate-950/90 px-4 py-3 text-sm text-slate-100 placeholder-slate-500 outline-none transition-colors focus:border-cyan-500/70 focus:ring-2 focus:ring-cyan-500/20 disabled:opacity-60"
            />
          </div>

          <button
            type="submit"
            disabled={isScanning || !urlInput.trim()}
            className="inline-flex cursor-pointer items-center justify-center gap-2 rounded-xl bg-cyan-500 px-6 py-3 text-sm font-semibold text-slate-950 transition-all hover:bg-cyan-400 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {isScanning ? (
              <>
                <SpinnerIcon className="h-4 w-4" />
                <span>Scanning...</span>
              </>
            ) : (
              <span>Scan URL</span>
            )}
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <span className="text-xs font-medium text-slate-500">
            Quick samples:
          </span>
          {SAMPLE_URLS.map((sample) => (
            <button
              key={sample.url}
              type="button"
              disabled={isScanning}
              onClick={() => handleSampleClick(sample.url)}
              className="cursor-pointer rounded-full border border-slate-700/80 bg-slate-950/80 px-3 py-1 font-mono text-[11px] text-slate-300 transition-colors hover:border-cyan-500/40 hover:bg-cyan-500/10 hover:text-cyan-200 disabled:cursor-not-allowed disabled:opacity-50"
              title={sample.url}
            >
              {sample.url}
            </button>
          ))}
        </div>
      </form>

      {error && (
        <div
          role="alert"
          className="flex items-start gap-3 rounded-xl border border-red-500/35 bg-red-500/10 p-4 text-sm text-red-200"
        >
          <AlertIcon className="mt-0.5 h-5 w-5 shrink-0 text-red-400" />
          <div>
            <p className="font-medium text-red-300">Scan Error</p>
            <p className="mt-0.5 text-red-200/90">{error}</p>
          </div>
        </div>
      )}

      {isScanning && (
        <div className="rounded-xl border border-cyan-500/20 bg-slate-950/70 p-8 text-center">
          <div className="inline-flex items-center gap-3 text-sm font-medium text-cyan-300">
            <SpinnerIcon className="h-5 w-5" />
            <span>
              Running heuristics, redirect check, VirusTotal &amp; AI summary...
            </span>
          </div>
          <p className="mt-2 text-xs text-slate-500">
            This usually takes a few seconds depending on external API latency.
          </p>
        </div>
      )}

      {!isScanning && result && (
        <div className="space-y-6">
          {/* Top summary: Risk score + Verdict */}
          <div
            className={`rounded-2xl border bg-slate-950/80 p-6 ${verdictStyles.ring}`}
          >
            <div className="flex flex-col gap-5 sm:flex-row sm:items-center sm:justify-between">
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-3">
                  <span
                    className={`inline-flex items-center rounded-full border px-3 py-1 text-xs font-semibold uppercase tracking-wide ${verdictStyles.badge}`}
                  >
                    {result.verdict}
                  </span>
                  <span className="rounded-full border border-slate-700 bg-slate-900 px-2.5 py-0.5 font-mono text-[11px] text-slate-400">
                    {result.redirect_count} redirect
                    {result.redirect_count === 1 ? '' : 's'}
                  </span>
                  <button
                    type="button"
                    onClick={() =>
                      exportForensicReport({
                        module: 'url',
                        target: result.url,
                        risk_score: result.risk_score,
                        verdict: result.verdict,
                        classification: result.verdict,
                        summary: result.ai_summary,
                        redFlags: result.red_flags,
                        recommendedActions: result.recommended_actions,
                        details: result,
                      })
                    }
                    className="inline-flex cursor-pointer items-center gap-1.5 rounded-full border border-cyan-500/35 bg-cyan-500/10 px-3 py-1 text-[11px] font-medium text-cyan-200 transition-colors hover:border-cyan-400/60 hover:bg-cyan-500/20"
                  >
                    Export PDF Report
                  </button>
                </div>
                <p className="mt-3 truncate font-mono text-xs text-slate-400">
                  Target:{' '}
                  <span className="text-slate-200">{result.url}</span>
                </p>
              </div>

              <div className="flex items-baseline gap-1.5 sm:text-right">
                <span
                  className={`text-4xl font-bold tabular-nums tracking-tight ${verdictStyles.scoreText}`}
                >
                  {result.risk_score}
                </span>
                <span className="text-sm font-medium text-slate-500">
                  / 100
                </span>
              </div>
            </div>

            <div className="mt-5">
              <div className="h-2.5 w-full overflow-hidden rounded-full bg-slate-800">
                <div
                  className={`h-full rounded-full transition-all duration-500 ${verdictStyles.bar}`}
                  style={{ width: `${Math.max(2, result.risk_score)}%` }}
                />
              </div>
              <div className="mt-2 flex justify-between font-mono text-[10px] uppercase tracking-wider text-slate-500">
                <span>0 Safe</span>
                <span>31 Suspicious</span>
                <span>66â€“100 High Risk</span>
              </div>
            </div>
          </div>

          {/* AI Summary + Red Flags */}
          <div className="grid gap-6 lg:grid-cols-2">
            <div className="rounded-2xl border border-slate-800 bg-slate-950/70 p-6">
              <div className="flex items-center gap-2 text-cyan-300">
                <SparkIcon className="h-4 w-4" />
                <h3 className="text-sm font-semibold uppercase tracking-wider">
                  AI Threat Summary &amp; Next Steps
                </h3>
              </div>
              <p className="mt-3 text-sm leading-relaxed text-slate-300">
                {result.ai_summary}
              </p>

              <h4 className="mt-5 text-xs font-semibold uppercase tracking-wider text-slate-400">
                Recommended Actions
              </h4>
              <ol className="mt-2.5 space-y-2">
                {result.recommended_actions.map((action, index) => (
                  <li
                    key={`${index}-${action.slice(0, 12)}`}
                    className="flex items-start gap-2.5 text-sm text-slate-300"
                  >
                    <span className="mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-full border border-cyan-500/30 bg-cyan-500/10 font-mono text-[11px] font-semibold text-cyan-300">
                      {index + 1}
                    </span>
                    <span className="leading-snug">{action}</span>
                  </li>
                ))}
              </ol>
            </div>

            <div className="rounded-2xl border border-slate-800 bg-slate-950/70 p-6">
              <div className="flex items-center justify-between">
                <h3 className="text-sm font-semibold uppercase tracking-wider text-slate-200">
                  Detected Red Flags
                </h3>
                <span className="rounded-full border border-slate-700 bg-slate-900 px-2.5 py-0.5 font-mono text-[11px] text-slate-400">
                  {result.red_flags.length}
                </span>
              </div>

              {result.red_flags.length === 0 ? (
                <div className="mt-4 flex items-center gap-3 rounded-xl border border-emerald-500/25 bg-emerald-500/10 p-4 text-sm text-emerald-200">
                  <CheckIcon className="h-5 w-5 shrink-0 text-emerald-400" />
                  <span>
                    No phishing red flags were detected for this URL.
                  </span>
                </div>
              ) : (
                <ul className="mt-4 space-y-2.5">
                  {result.red_flags.map((flag, index) => (
                    <li
                      key={`${index}-${flag.slice(0, 16)}`}
                      className="flex items-start gap-2.5 rounded-lg border border-red-500/20 bg-red-500/5 px-3.5 py-2.5 text-sm text-red-100/90"
                    >
                      <AlertIcon className="mt-0.5 h-4 w-4 shrink-0 text-red-400" />
                      <span>{flag}</span>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>

          {/* Technical Breakdown */}
          <div className="space-y-4">
            <h3 className="text-sm font-semibold uppercase tracking-wider text-slate-300">
              Technical Breakdown
            </h3>

            <div className="grid gap-4 lg:grid-cols-2">
              {/* VirusTotal Card */}
              <div className="rounded-2xl border border-slate-800 bg-slate-950/70 p-5">
                <div className="flex items-center justify-between gap-2">
                  <h4 className="text-sm font-semibold text-white">
                    VirusTotal v3 Reputation
                  </h4>
                  <span
                    className={`rounded-full border px-2.5 py-0.5 text-[11px] font-medium ${vtBadge.className}`}
                  >
                    {vtBadge.label}
                  </span>
                </div>

                <div className="mt-4 grid grid-cols-2 gap-3 sm:grid-cols-4">
                  <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-3 text-center">
                    <p className="text-xl font-bold tabular-nums text-red-400">
                      {result.virustotal?.malicious ?? 0}
                    </p>
                    <p className="mt-0.5 text-[10px] uppercase tracking-wider text-slate-400">
                      Malicious
                    </p>
                  </div>
                  <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-3 text-center">
                    <p className="text-xl font-bold tabular-nums text-amber-300">
                      {result.virustotal?.suspicious ?? 0}
                    </p>
                    <p className="mt-0.5 text-[10px] uppercase tracking-wider text-slate-400">
                      Suspicious
                    </p>
                  </div>
                  <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-3 text-center">
                    <p className="text-xl font-bold tabular-nums text-emerald-300">
                      {result.virustotal?.harmless ?? 0}
                    </p>
                    <p className="mt-0.5 text-[10px] uppercase tracking-wider text-slate-400">
                      Harmless
                    </p>
                  </div>
                  <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-3 text-center">
                    <p className="text-xl font-bold tabular-nums text-slate-300">
                      {result.virustotal?.undetected ?? 0}
                    </p>
                    <p className="mt-0.5 text-[10px] uppercase tracking-wider text-slate-400">
                      Undetected
                    </p>
                  </div>
                </div>

                <p className="mt-3 text-xs text-slate-400">
                  {result.virustotal?.message || 'No VirusTotal details available.'}
                </p>
              </div>

              {/* Final Redirect Card */}
              <div className="rounded-2xl border border-slate-800 bg-slate-950/70 p-5">
                <div className="flex items-center justify-between gap-2">
                  <h4 className="text-sm font-semibold text-white">
                    Redirect Destination
                  </h4>
                  <span
                    className={`rounded-full border px-2.5 py-0.5 text-[11px] font-medium ${
                      redirected
                        ? 'border-amber-500/30 bg-amber-500/10 text-amber-300'
                        : 'border-slate-700 bg-slate-900 text-slate-300'
                    }`}
                  >
                    {result.redirect_count} Hop
                    {result.redirect_count === 1 ? '' : 's'}
                  </span>
                </div>

                <div className="mt-4 space-y-3 text-xs">
                  <div>
                    <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                      Submitted URL
                    </p>
                    <p className="mt-1 break-all rounded-lg border border-slate-800 bg-slate-900/70 px-3 py-2 font-mono text-slate-300">
                      {result.url}
                    </p>
                  </div>
                  <div>
                    <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                      Final Redirect URL
                    </p>
                    <p className="mt-1 break-all rounded-lg border border-slate-800 bg-slate-900/70 px-3 py-2 font-mono text-cyan-200">
                      {result.final_url}
                    </p>
                  </div>
                </div>
              </div>
            </div>

            {/* Heuristic Checks Table */}
            <div className="overflow-hidden rounded-2xl border border-slate-800 bg-slate-950/70">
              <div className="border-b border-slate-800 px-5 py-3.5">
                <h4 className="text-sm font-semibold text-white">
                  Heuristic &amp; Structural Checks
                </h4>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-sm">
                  <thead className="border-b border-slate-800 bg-slate-900/60 text-[11px] uppercase tracking-wider text-slate-400">
                    <tr>
                      <th className="px-5 py-3 font-medium">Check</th>
                      <th className="px-5 py-3 font-medium">Status</th>
                      <th className="px-5 py-3 font-medium">Impact</th>
                      <th className="px-5 py-3 font-medium">Details</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/80">
                    {result.heuristic_checks.map((check) => (
                      <tr key={check.name} className="hover:bg-slate-900/40">
                        <td className="whitespace-nowrap px-5 py-3 font-medium text-slate-200">
                          {check.name}
                        </td>
                        <td className="whitespace-nowrap px-5 py-3">
                          <span
                            className={`inline-flex rounded-full border px-2.5 py-0.5 text-[11px] font-medium capitalize ${getCheckBadgeClass(check.status)}`}
                          >
                            {check.status}
                          </span>
                        </td>
                        <td className="whitespace-nowrap px-5 py-3 font-mono text-xs text-slate-300">
                          {check.points > 0 ? `+${check.points}` : '0'}
                        </td>
                        <td className="px-5 py-3 text-xs text-slate-400">
                          {check.detail}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}

