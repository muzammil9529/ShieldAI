import { useEffect, useRef, useState } from 'react'
import { exportForensicReport } from '../utils/exportReport.js'

const API_DEEPFAKE_URL = (import.meta.env.VITE_API_URL || 'http://localhost:8000').replace(/\/$/, '') + '/api/scan/deepfake'
const ALLOWED_TYPES = ['image/jpeg', 'image/png', 'image/webp']
const MAX_FILE_BYTES = 10 * 1024 * 1024

function getVerdictStyles(verdict) {
  if (verdict === 'HIGH RISK') {
    return {
      badge: 'border-red-500/40 bg-red-500/15 text-red-300',
      bar: 'bg-red-500 shadow-[0_0_12px_rgba(239,68,68,0.5)]',
      scoreText: 'text-red-400',
      ring: 'border-red-500/30',
    }
  }
  if (verdict === 'SUSPICIOUS') {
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
    return detail[0]?.msg || 'Invalid image upload.'
  }
  return 'Unable to analyze media. Please check the file and try again.'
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

function MetadataRow({ label, value, valueClass = 'text-slate-200' }) {
  return (
    <div className="flex flex-col gap-1 rounded-xl border border-slate-800 bg-slate-900/70 px-4 py-3">
      <span className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">
        {label}
      </span>
      <span className={`break-words font-mono text-xs ${valueClass}`}>
        {value}
      </span>
    </div>
  )
}

export default function DeepfakeAnalyzer() {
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
    const validExt = ['jpg', 'jpeg', 'png', 'webp'].includes(ext)
    if (!ALLOWED_TYPES.includes(file.type) && !validExt) {
      setError('Unsupported file format. Please upload a JPEG, PNG, or WEBP image.')
      return
    }
    if (file.size > MAX_FILE_BYTES) {
      setError('Image exceeds the maximum allowed size of 10 MB.')
      return
    }

    if (previewUrl) {
      URL.revokeObjectURL(previewUrl)
    }
    setError('')
    setResult(null)
    setSelectedFile(file)
    setPreviewUrl(URL.createObjectURL(file))
  }

  function removeFile() {
    if (previewUrl) {
      URL.revokeObjectURL(previewUrl)
    }
    setSelectedFile(null)
    setPreviewUrl('')
    setResult(null)
    setError('')
    if (fileInputRef.current) {
      fileInputRef.current.value = ''
    }
  }

  async function handleAnalyze(event) {
    event.preventDefault()
    if (!selectedFile) {
      setError('Please select or drop an image to analyze.')
      return
    }

    setError('')
    setIsScanning(true)

    try {
      const formData = new FormData()
      formData.append('file', selectedFile)

      const response = await fetch(API_DEEPFAKE_URL, {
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
  const meta = result?.forensic_metadata

  return (
    <div className="space-y-6">
      <div>
        <div className="mb-3 inline-flex items-center gap-2 rounded-full border border-cyan-500/30 bg-cyan-500/10 px-3 py-1 font-mono text-[11px] uppercase tracking-wider text-cyan-300">
          <span>Module 03</span>
          <span className="text-slate-600">/</span>
          <span>Forensic Analysis</span>
        </div>
        <h2 className="text-2xl font-semibold tracking-tight text-white">
          Deepfake &amp; AI Media Analyzer
        </h2>
        <p className="mt-1.5 max-w-2xl text-sm leading-relaxed text-slate-400">
          2-layer media forensics combining local EXIF/PNG metadata inspection
          for AI generator tags with Gemini Vision artifact analysis to spot
          synthetic imagery, face-swaps, and heavy manipulation.
        </p>
      </div>

      <form onSubmit={handleAnalyze} className="space-y-4">
        <input
          ref={fileInputRef}
          type="file"
          accept="image/jpeg,image/png,image/webp"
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
            className={`flex min-h-56 cursor-pointer flex-col items-center justify-center rounded-2xl border border-dashed px-6 py-10 text-center transition-colors ${
              isDragging
                ? 'border-cyan-400 bg-cyan-500/10 text-cyan-200'
                : 'border-slate-700 bg-slate-950/80 text-slate-400 hover:border-cyan-500/50 hover:bg-slate-900/60'
            }`}
          >
            <div className="flex h-14 w-14 items-center justify-center rounded-full border border-slate-800 bg-slate-900 text-cyan-400">
              <UploadIcon className="h-6 w-6" />
            </div>
            <p className="mt-4 text-sm font-medium text-slate-200">
              Drop an image here or click to upload
            </p>
            <p className="mt-1 text-xs text-slate-500">
              JPEG, PNG, or WEBP Â· Max 10 MB Â· Photos, portraits, profile pics,
              or viral images
            </p>
          </div>
        ) : (
          <div className="overflow-hidden rounded-2xl border border-slate-700 bg-slate-950/90">
            <div className="flex items-center justify-between border-b border-slate-800 px-4 py-3">
              <div className="min-w-0">
                <p className="truncate text-sm font-medium text-slate-200">
                  {selectedFile.name}
                </p>
                <p className="font-mono text-[11px] text-slate-500">
                  {formatFileSize(selectedFile.size)} Â·{' '}
                  {selectedFile.type || 'image'}
                </p>
              </div>
              <button
                type="button"
                onClick={removeFile}
                disabled={isScanning}
                title="Remove image"
                className="inline-flex h-8 w-8 cursor-pointer items-center justify-center rounded-lg border border-slate-700 bg-slate-900 text-slate-400 transition-colors hover:border-red-500/40 hover:bg-red-500/10 hover:text-red-300 disabled:opacity-50"
              >
                <CloseIcon className="h-4 w-4" />
              </button>
            </div>
            <div className="flex items-center justify-center bg-slate-950 p-4">
              <img
                src={previewUrl}
                alt="Selected media preview"
                className="max-h-72 rounded-xl object-contain"
              />
            </div>
          </div>
        )}

        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <p className="text-xs text-slate-500">
            Images are inspected in memory and are not permanently stored.
            Missing EXIF tags alone do not flag a photo as fake.
          </p>

          <button
            type="submit"
            disabled={!selectedFile || isScanning}
            className="inline-flex shrink-0 cursor-pointer items-center justify-center gap-2 rounded-xl bg-cyan-500 px-6 py-2.5 text-sm font-semibold text-slate-950 transition-all hover:bg-cyan-400 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {isScanning ? (
              <>
                <SpinnerIcon className="h-4 w-4" />
                <span>Analyzing...</span>
              </>
            ) : (
              <span>Analyze Media</span>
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
              Extracting EXIF/metadata signatures and inspecting visual
              forensics with Gemini Vision...
            </span>
          </div>
          <p className="mt-2 text-xs text-slate-500">
            Checking lighting, skin texture, facial symmetry, hands, and
            embedded AI provenance tags.
          </p>
        </div>
      )}

      {!isScanning && result && (
        <div className="space-y-6">
          {/* Risk Score Bar + Verdict & Classification Badges */}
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
                    {result.classification}
                  </span>
                  <button
                    type="button"
                    onClick={() =>
                      exportForensicReport({
                        module: 'deepfake',
                        target: selectedFile?.name || 'Uploaded media image',
                        risk_score: result.risk_score,
                        verdict: result.verdict,
                        classification: result.classification,
                        summary: result.summary,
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
                <p className="mt-3 font-mono text-xs text-slate-400">
                  {meta?.format} Â· {meta?.resolution} Â· {meta?.file_size_kb} KB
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

          {/* AI Threat Summary & Red Flags */}
          <div className="grid gap-6 lg:grid-cols-2">
            <div className="rounded-2xl border border-slate-800 bg-slate-950/70 p-6">
              <div className="flex items-center gap-2 text-cyan-300">
                <SparkIcon className="h-4 w-4" />
                <h3 className="text-sm font-semibold uppercase tracking-wider">
                  AI Threat Summary &amp; Next Steps
                </h3>
              </div>
              <p className="mt-3 text-sm leading-relaxed text-slate-300">
                {result.summary}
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
                    No deepfake artifacts or synthetic metadata red flags were
                    detected.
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

          {/* Forensic Metadata Breakdown */}
          {meta && (
            <div className="rounded-2xl border border-slate-800 bg-slate-950/70 p-6">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="text-sm font-semibold uppercase tracking-wider text-slate-200">
                  Forensic Metadata Breakdown
                </h3>
                <span
                  className={`rounded-full border px-2.5 py-0.5 text-[11px] font-medium ${
                    meta.ai_metadata_found
                      ? 'border-red-500/35 bg-red-500/15 text-red-300'
                      : 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
                  }`}
                >
                  {meta.ai_metadata_found
                    ? 'AI Metadata Found'
                    : 'No AI Tags Found'}
                </span>
              </div>

              <div className="mt-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                <MetadataRow label="Format" value={meta.format} />
                <MetadataRow label="Resolution" value={meta.resolution} />
                <MetadataRow
                  label="File Size"
                  value={`${meta.file_size_kb} KB`}
                />
                <MetadataRow label="Color Mode" value={meta.color_mode} />
                <MetadataRow
                  label="EXIF Status"
                  value={
                    meta.exif_present ? 'Present' : 'Not Present (Stripped)'
                  }
                  valueClass={
                    meta.exif_present ? 'text-emerald-300' : 'text-slate-400'
                  }
                />
                <MetadataRow
                  label="Camera Make / Model"
                  value={meta.camera_model || 'Not recorded'}
                  valueClass={
                    meta.camera_model ? 'text-slate-200' : 'text-slate-500'
                  }
                />
                <MetadataRow
                  label="Software / Generator Tag"
                  value={meta.software_tag || 'Not recorded'}
                  valueClass={
                    meta.software_tag ? 'text-amber-300' : 'text-slate-500'
                  }
                />
                <MetadataRow
                  label="AI / C2PA Signatures"
                  value={
                    meta.ai_metadata_found
                      ? meta.ai_tags_matched?.join(', ') || 'Detected'
                      : 'None detected'
                  }
                  valueClass={
                    meta.ai_metadata_found ? 'text-red-300' : 'text-emerald-300'
                  }
                />
              </div>

              {!meta.exif_present && (
                <p className="mt-3 text-[11px] text-slate-500">
                  Note: Messaging and social apps (WhatsApp, Instagram, X)
                  automatically strip EXIF metadata, so missing EXIF alone does
                  not mean an image is AI-generated.
                </p>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  )
}

