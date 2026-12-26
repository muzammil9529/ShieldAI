import { useEffect, useRef, useState } from 'react'
import { exportForensicReport } from '../utils/exportReport.js'

const API_SCAM_URL = (import.meta.env.VITE_API_URL || 'http://localhost:8000').replace(/\/$/, '') + '/api/scan/scam'
const ALLOWED_TYPES = ['image/png', 'image/jpeg', 'image/webp']
const MAX_FILE_BYTES = 5 * 1024 * 1024

const SAMPLE_MESSAGES = [
  {
    label: 'Genuine Bank SMS (TRAI DLT)',
    text: 'SBI: Rs. 1,450.00 debited from A/c XX4821 on 25-Dec-26 via UPI Ref 635912847102. If not done by you, call 1800111109. -SBIBNK-S',
  },
  {
    label: 'Fake KYC / Account Block Scam',
    text: 'URGENT: Your HDFC Bank account will be suspended within 2 hours due to incomplete PAN KYC. Update immediately at http://hdfc-pan-kyc-update.xyz/verify-login or call +91-9876543210.',
  },
  {
    label: 'Electricity / Courier Scam',
    text: 'Dear customer, your electricity power will be disconnected tonight at 9:30 PM because previous month bill was not updated. Immediately contact our officer on 9123456789.',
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

function formatErrorMessage(detail) {
  if (typeof detail === 'string' && detail.trim()) {
    return detail
  }
  if (Array.isArray(detail) && detail.length > 0) {
    return detail[0]?.msg || 'Invalid request input.'
  }
  return 'Unable to analyze input. Please check your message/image and try again.'
}

function formatFileSize(bytes) {
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`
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

function UploadIcon({ className = 'h-6 w-6' }) {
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
      <path d="M21 15v4a2 2 0 01-2 2H5a2 2 0 01-2-2v-4" />
      <polyline points="17 8 12 3 7 8" />
      <line x1="12" y1="3" x2="12" y2="15" />
    </svg>
  )
}

function CloseIcon({ className = 'h-4 w-4' }) {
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
      <line x1="18" y1="6" x2="6" y2="18" />
      <line x1="6" y1="6" x2="18" y2="18" />
    </svg>
  )
}

export default function ScamAnalyzer() {
  const [messageText, setMessageText] = useState('')
  const [selectedFile, setSelectedFile] = useState(null)
  const [previewUrl, setPreviewUrl] = useState('')
  const [isDragging, setIsDragging] = useState(false)
  const [isScanning, setIsScanning] = useState(false)
  const [error, setError] = useState('')
  const [result, setResult] = useState(null)
  const fileInputRef = useRef(null)

  useEffect(() => {
    return () => {
      if (previewUrl) {
        URL.revokeObjectURL(previewUrl)
      }
    }
  }, [previewUrl])

  function applyFile(file) {
    if (!file) return

    const ext = file.name.toLowerCase().split('.').pop()
    const validExt = ['png', 'jpg', 'jpeg', 'webp'].includes(ext)
    if (!ALLOWED_TYPES.includes(file.type) && !validExt) {
      setError('Unsupported file format. Please upload a PNG, JPG, JPEG, or WEBP screenshot.')
      return
    }
    if (file.size > MAX_FILE_BYTES) {
      setError('Screenshot exceeds the 5 MB limit. Please upload a smaller image.')
      return
    }

    if (previewUrl) {
      URL.revokeObjectURL(previewUrl)
    }
    setError('')
    setSelectedFile(file)
    setPreviewUrl(URL.createObjectURL(file))
  }

  function removeFile() {
    if (previewUrl) {
      URL.revokeObjectURL(previewUrl)
    }
    setSelectedFile(null)
    setPreviewUrl('')
    if (fileInputRef.current) {
      fileInputRef.current.value = ''
    }
  }

  async function runAnalysis(textOverride = messageText, fileOverride = selectedFile) {
    const cleanedText = (textOverride || '').trim()
    if (!cleanedText && !fileOverride) {
      setError('Please paste a message, upload a screenshot, or provide both.')
      setResult(null)
      return
    }

    setError('')
    setIsScanning(true)

    try {
      const formData = new FormData()
      if (cleanedText) {
        formData.append('text', cleanedText)
      }
      if (fileOverride) {
        formData.append('file', fileOverride)
      }

      const response = await fetch(API_SCAM_URL, {
        method: 'POST',
        body: formData,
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
    runAnalysis(messageText, selectedFile)
  }

  function handleSampleClick(sampleText) {
    setMessageText(sampleText)
    removeFile()
    runAnalysis(sampleText, null)
  }

  function handleDragOver(event) {
    event.preventDefault()
    if (!isScanning) setIsDragging(true)
  }

  function handleDragLeave(event) {
    event.preventDefault()
    setIsDragging(false)
  }

  function handleDrop(event) {
    event.preventDefault()
    setIsDragging(false)
    if (isScanning) return
    const file = event.dataTransfer.files?.[0]
    if (file) applyFile(file)
  }

  const verdictStyles = result ? getVerdictStyles(result.verdict) : null
  const canSubmit = !isScanning && (Boolean(messageText.trim()) || Boolean(selectedFile))

  return (
    <div className="space-y-6">
      <div>
        <div className="mb-3 inline-flex items-center gap-2 rounded-full border border-cyan-500/30 bg-cyan-500/10 px-3 py-1 font-mono text-[11px] uppercase tracking-wider text-cyan-300">
          <span>Module 02</span>
          <span className="text-slate-600">/</span>
          <span>Multimodal Analysis</span>
        </div>
        <h2 className="text-2xl font-semibold tracking-tight text-white">
          Scam &amp; Screenshot Analyzer
        </h2>
        <p className="mt-1.5 max-w-2xl text-sm leading-relaxed text-slate-400">
          Paste a suspicious SMS, WhatsApp message, or email, upload a
          screenshot, or combine both to detect social engineering, Indian &amp;
          global fraud patterns, and manipulation tactics.
        </p>
      </div>

      <form onSubmit={handleSubmit} className="space-y-4">
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-xs font-medium text-slate-500">
            Quick demo presets:
          </span>
          {SAMPLE_MESSAGES.map((sample) => (
            <button
              key={sample.label}
              type="button"
              disabled={isScanning}
              onClick={() => handleSampleClick(sample.text)}
              className="cursor-pointer rounded-full border border-slate-700/80 bg-slate-950/80 px-3 py-1 text-[11px] font-medium text-slate-300 transition-colors hover:border-cyan-500/40 hover:bg-cyan-500/10 hover:text-cyan-200 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {sample.label}
            </button>
          ))}
        </div>

        <div className="grid gap-4 lg:grid-cols-2">
          {/* Text Input Panel */}
          <div className="flex flex-col rounded-2xl border border-slate-800 bg-slate-950/70 p-4">
            <div className="mb-2 flex items-center justify-between">
              <label
                htmlFor="scam-message-input"
                className="text-xs font-semibold uppercase tracking-wider text-slate-300"
              >
                Message Text (Optional)
              </label>
              {messageText && (
                <button
                  type="button"
                  onClick={() => setMessageText('')}
                  disabled={isScanning}
                  className="cursor-pointer text-xs text-slate-500 transition-colors hover:text-slate-300 disabled:opacity-50"
                >
                  Clear
                </button>
              )}
            </div>
            <textarea
              id="scam-message-input"
              value={messageText}
              onChange={(event) => setMessageText(event.target.value)}
              disabled={isScanning}
              rows={7}
              placeholder="Paste suspicious SMS, WhatsApp forward, Telegram offer, or email text here..."
              className="w-full flex-1 resize-none rounded-xl border border-slate-700 bg-slate-950/90 p-3.5 text-sm leading-relaxed text-slate-100 placeholder-slate-500 outline-none transition-colors focus:border-cyan-500/70 focus:ring-2 focus:ring-cyan-500/20 disabled:opacity-60"
            />
            <div className="mt-2 flex items-center justify-between text-[11px] text-slate-500">
              <span>Supports English, Hinglish, and pasted links</span>
              <span className="font-mono">{messageText.length} chars</span>
            </div>
          </div>

          {/* Screenshot Upload Panel */}
          <div className="flex flex-col rounded-2xl border border-slate-800 bg-slate-950/70 p-4">
            <div className="mb-2 flex items-center justify-between">
              <span className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                Screenshot Image (Optional)
              </span>
              <span className="font-mono text-[11px] text-slate-500">
                PNG / JPG / WEBP Â· Max 5 MB
              </span>
            </div>

            <input
              ref={fileInputRef}
              type="file"
              accept="image/png,image/jpeg,image/webp"
              className="hidden"
              disabled={isScanning}
              onChange={(event) => applyFile(event.target.files?.[0])}
            />

            {!selectedFile ? (
              <div
                role="button"
                tabIndex={0}
                onClick={() => !isScanning && fileInputRef.current?.click()}
                onKeyDown={(event) => {
                  if ((event.key === 'Enter' || event.key === ' ') && !isScanning) {
                    event.preventDefault()
                    fileInputRef.current?.click()
                  }
                }}
                onDragOver={handleDragOver}
                onDragLeave={handleDragLeave}
                onDrop={handleDrop}
                className={`flex flex-1 cursor-pointer flex-col items-center justify-center rounded-xl border border-dashed px-4 py-8 text-center transition-colors ${
                  isDragging
                    ? 'border-cyan-400 bg-cyan-500/10 text-cyan-200'
                    : 'border-slate-700 bg-slate-950/80 text-slate-400 hover:border-cyan-500/50 hover:bg-slate-900/60'
                }`}
              >
                <div className="flex h-12 w-12 items-center justify-center rounded-full border border-slate-800 bg-slate-900 text-cyan-400">
                  <UploadIcon className="h-5 w-5" />
                </div>
                <p className="mt-3 text-sm font-medium text-slate-200">
                  Drop screenshot here or click to browse
                </p>
                <p className="mt-1 text-xs text-slate-500">
                  SMS, WhatsApp, UPI, QR payment, or email screenshots
                </p>
              </div>
            ) : (
              <div className="relative flex flex-1 flex-col overflow-hidden rounded-xl border border-slate-700 bg-slate-950/90">
                <div className="flex items-center justify-between border-b border-slate-800 px-3 py-2">
                  <div className="min-w-0">
                    <p className="truncate text-xs font-medium text-slate-200">
                      {selectedFile.name}
                    </p>
                    <p className="font-mono text-[10px] text-slate-500">
                      {formatFileSize(selectedFile.size)}
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={removeFile}
                    disabled={isScanning}
                    title="Remove screenshot"
                    className="inline-flex h-7 w-7 cursor-pointer items-center justify-center rounded-lg border border-slate-700 bg-slate-900 text-slate-400 transition-colors hover:border-red-500/40 hover:bg-red-500/10 hover:text-red-300 disabled:opacity-50"
                  >
                    <CloseIcon className="h-3.5 w-3.5" />
                  </button>
                </div>
                <div className="flex flex-1 items-center justify-center bg-slate-950 p-3">
                  <img
                    src={previewUrl}
                    alt="Uploaded screenshot preview"
                    className="max-h-48 rounded-lg object-contain"
                  />
                </div>
              </div>
            )}
          </div>
        </div>

        {/* Submit button */}
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-end">
          <button
            type="submit"
            disabled={!canSubmit}
            className="inline-flex shrink-0 cursor-pointer items-center justify-center gap-2 rounded-xl bg-cyan-500 px-6 py-2.5 text-sm font-semibold text-slate-950 transition-all hover:bg-cyan-400 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {isScanning ? (
              <>
                <SpinnerIcon className="h-4 w-4" />
                <span>Analyzing...</span>
              </>
            ) : (
              <span>Analyze Threat</span>
            )}
          </button>
        </div>
      </form>

      {error && (
        <div
          role="alert"
          className="flex items-start gap-3 rounded-xl border border-red-500/35 bg-red-500/10 p-4 text-sm text-red-200"
        >
          <AlertIcon className="mt-0.5 h-5 w-5 shrink-0 text-red-400" />
          <div>
            <p className="font-medium text-red-300">Analysis Error</p>
            <p className="mt-0.5 text-red-200/90">{error}</p>
          </div>
        </div>
      )}

      {isScanning && (
        <div className="rounded-xl border border-cyan-500/20 bg-slate-950/70 p-8 text-center">
          <div className="inline-flex items-center gap-3 text-sm font-medium text-cyan-300">
            <SpinnerIcon className="h-5 w-5" />
            <span>
              Inspecting scam patterns, extracting text &amp; URLs, and running
              multimodal AI analysis...
            </span>
          </div>
          <p className="mt-2 text-xs text-slate-500">
            Screenshot OCR and Gemini vision inspection may take a few seconds.
          </p>
        </div>
      )}

      {!isScanning && result && (
        <div className="space-y-6">
          {/* Risk Score & Verdict Card */}
          <div
            className={`rounded-2xl border bg-slate-950/80 p-6 ${verdictStyles.ring}`}
          >
            <div className="flex flex-col gap-5 sm:flex-row sm:items-center sm:justify-between">
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-2.5">
                  <span
                    className={`inline-flex items-center rounded-full border px-3 py-1 text-xs font-semibold uppercase tracking-wide ${verdictStyles.badge}`}
                  >
                    {result.verdict}
                  </span>
                  <span className="rounded-full border border-cyan-500/30 bg-cyan-500/10 px-3 py-1 text-xs font-medium text-cyan-200">
                    {result.scam_category}
                  </span>
                  <span className="rounded-full border border-slate-700 bg-slate-900 px-2.5 py-0.5 font-mono text-[11px] uppercase text-slate-400">
                    {result.input_type}
                  </span>
                  <button
                    type="button"
                    onClick={() =>
                      exportForensicReport({
                        module: 'scam',
                        target:
                          messageText.trim() ||
                          result.extracted_text ||
                          selectedFile?.name ||
                          'Uploaded screenshot',
                        risk_score: result.risk_score,
                        verdict: result.verdict,
                        classification: result.scam_category,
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

                {result.manipulation_tactics?.length > 0 && (
                  <div className="mt-3 flex flex-wrap items-center gap-1.5">
                    <span className="text-[11px] font-medium text-slate-500">
                      Tactics:
                    </span>
                    {result.manipulation_tactics.map((tactic) => (
                      <span
                        key={tactic}
                        className="rounded-md border border-amber-500/25 bg-amber-500/10 px-2 py-0.5 text-[11px] text-amber-200"
                      >
                        {tactic}
                      </span>
                    ))}
                  </div>
                )}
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
                    No scam or social engineering red flags were detected.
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

          {/* Extracted Screenshot Text & URLs */}
          {(result.extracted_text || result.extracted_urls?.length > 0) && (
            <div className="grid gap-4 lg:grid-cols-2">
              {result.extracted_text && (
                <div className="rounded-2xl border border-slate-800 bg-slate-950/70 p-5">
                  <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                    Extracted Screenshot Text (OCR)
                  </h4>
                  <pre className="mt-3 max-h-56 overflow-y-auto whitespace-pre-wrap rounded-xl border border-slate-800 bg-slate-900/70 p-3.5 font-mono text-xs leading-relaxed text-slate-300">
                    {result.extracted_text}
                  </pre>
                </div>
              )}

              {result.extracted_urls?.length > 0 && (
                <div className="rounded-2xl border border-slate-800 bg-slate-950/70 p-5">
                  <div className="flex items-center justify-between">
                    <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                      Extracted Links (Defanged / Non-Clickable)
                    </h4>
                    <span className="rounded-full border border-slate-700 bg-slate-900 px-2 py-0.5 font-mono text-[10px] text-slate-400">
                      {result.extracted_urls.length}
                    </span>
                  </div>
                  <ul className="mt-3 space-y-2">
                    {result.extracted_urls.map((url) => (
                      <li
                        key={url}
                        className="break-all rounded-lg border border-slate-800 bg-slate-900/70 px-3 py-2 font-mono text-xs text-cyan-200"
                      >
                        {url}
                      </li>
                    ))}
                  </ul>
                  <p className="mt-2.5 text-[11px] text-slate-500">
                    Links are intentionally shown as plain text for safety. Paste
                    them into the URL Scanner tab for deep inspection.
                  </p>
                </div>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  )
}

