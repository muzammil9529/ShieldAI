function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;')
}

function defangUrl(url) {
  if (!url) return ''
  return String(url)
    .replace(/^https:\/\//i, 'hxxps://')
    .replace(/^http:\/\//i, 'hxxp://')
    .replace(/\./g, '[.]')
}

function normalizeVerdict(verdict) {
  const cleaned = String(verdict || '').trim().toUpperCase()
  if (cleaned === 'HIGH RISK' || cleaned === 'HIGH_RISK') return 'HIGH RISK'
  if (cleaned === 'SUSPICIOUS') return 'SUSPICIOUS'
  return 'SAFE'
}

function getModuleLabel(moduleKey) {
  const key = String(moduleKey || '').toLowerCase()
  if (key === 'url') return 'URL Phishing'
  if (key === 'deepfake') return 'Deepfake Media'
  return 'Scam & SMS'
}

function getVerdictColors(verdict) {
  if (verdict === 'HIGH RISK') {
    return { bg: '#fef2f2', border: '#fecaca', text: '#b91c1c', bar: '#dc2626' }
  }
  if (verdict === 'SUSPICIOUS') {
    return { bg: '#fffbeb', border: '#fde68a', text: '#b45309', bar: '#d97706' }
  }
  return { bg: '#ecfdf5', border: '#a7f3d0', text: '#047857', bar: '#059669' }
}

function buildTechnicalSection(moduleKey, details) {
  if (!details || typeof details !== 'object') return ''

  const key = String(moduleKey || '').toLowerCase()

  if (key === 'url') {
    const vt = details.virustotal || {}
    const checks = Array.isArray(details.heuristic_checks) ? details.heuristic_checks : []
    const checksRows = checks
      .map(
        (c) => `
          <tr>
            <td>${escapeHtml(c.name)}</td>
            <td><span class="pill pill-${escapeHtml(c.status)}">${escapeHtml(String(c.status || '').toUpperCase())}</span></td>
            <td class="mono">${Number(c.points) > 0 ? `+${Number(c.points)}` : '0'}</td>
            <td>${escapeHtml(c.detail)}</td>
          </tr>
        `,
      )
      .join('')

    return `
      <section class="card">
        <h2>Technical Breakdown — URL &amp; Reputation</h2>
        <div class="meta-grid">
          <div class="meta-item"><span class="meta-label">VirusTotal Status</span><span class="meta-value">${escapeHtml(vt.status || 'unknown')}</span></div>
          <div class="meta-item"><span class="meta-label">Malicious Engines</span><span class="meta-value">${escapeHtml(vt.malicious ?? 0)} / ${escapeHtml(vt.total_engines ?? 0)}</span></div>
          <div class="meta-item"><span class="meta-label">Suspicious Engines</span><span class="meta-value">${escapeHtml(vt.suspicious ?? 0)}</span></div>
          <div class="meta-item"><span class="meta-label">Redirect Hops</span><span class="meta-value">${escapeHtml(details.redirect_count ?? 0)}</span></div>
        </div>
        ${details.final_url ? `<p class="sub-label">Final Destination (defanged)</p><div class="mono-box">${escapeHtml(defangUrl(details.final_url))}</div>` : ''}
        ${
          checks.length > 0
            ? `<table class="data-table"><thead><tr><th>Heuristic Check</th><th>Status</th><th>Impact</th><th>Detail</th></tr></thead><tbody>${checksRows}</tbody></table>`
            : ''
        }
      </section>
    `
  }

  if (key === 'deepfake') {
    const m = details.forensic_metadata || {}
    return `
      <section class="card">
        <h2>Forensic Metadata Breakdown</h2>
        <div class="meta-grid">
          <div class="meta-item"><span class="meta-label">Format</span><span class="meta-value">${escapeHtml(m.format || '—')}</span></div>
          <div class="meta-item"><span class="meta-label">Resolution</span><span class="meta-value">${escapeHtml(m.resolution || '—')}</span></div>
          <div class="meta-item"><span class="meta-label">File Size</span><span class="meta-value">${m.file_size_kb != null ? `${escapeHtml(m.file_size_kb)} KB` : '—'}</span></div>
          <div class="meta-item"><span class="meta-label">Color Mode</span><span class="meta-value">${escapeHtml(m.color_mode || '—')}</span></div>
          <div class="meta-item"><span class="meta-label">EXIF Present</span><span class="meta-value">${m.exif_present ? 'Yes' : 'No (Stripped)'}</span></div>
          <div class="meta-item"><span class="meta-label">Camera Make / Model</span><span class="meta-value">${escapeHtml(m.camera_model || 'Not recorded')}</span></div>
          <div class="meta-item"><span class="meta-label">Software Tag</span><span class="meta-value">${escapeHtml(m.software_tag || 'Not recorded')}</span></div>
          <div class="meta-item"><span class="meta-label">AI / C2PA Signatures</span><span class="meta-value">${m.ai_metadata_found ? escapeHtml((m.ai_tags_matched || []).join(', ') || 'Detected') : 'None detected'}</span></div>
        </div>
      </section>
    `
  }

  // Scam & SMS
  const tactics = Array.isArray(details.manipulation_tactics) ? details.manipulation_tactics : []
  const urls = Array.isArray(details.extracted_urls) ? details.extracted_urls : []
  const extractedText = details.extracted_text

  if (!tactics.length && !urls.length && !extractedText && !details.input_type) {
    return ''
  }

  return `
    <section class="card">
      <h2>Technical Breakdown — Message &amp; Indicators</h2>
      <div class="meta-grid">
        <div class="meta-item"><span class="meta-label">Input Type</span><span class="meta-value">${escapeHtml(details.input_type || 'text')}</span></div>
        <div class="meta-item"><span class="meta-label">Category</span><span class="meta-value">${escapeHtml(details.scam_category || '—')}</span></div>
      </div>
      ${
        tactics.length
          ? `<p class="sub-label">Manipulation Tactics</p><div class="tag-row">${tactics.map((t) => `<span class="tag">${escapeHtml(t)}</span>`).join('')}</div>`
          : ''
      }
      ${
        urls.length
          ? `<p class="sub-label">Extracted Links (defanged)</p>${urls.map((u) => `<div class="mono-box">${escapeHtml(defangUrl(u))}</div>`).join('')}`
          : ''
      }
      ${
        extractedText
          ? `<p class="sub-label">Extracted Screenshot Text (OCR)</p><pre class="ocr-box">${escapeHtml(extractedText)}</pre>`
          : ''
      }
    </section>
  `
}

export function exportForensicReport(reportData) {
  const verdict = normalizeVerdict(reportData.verdict)
  const colors = getVerdictColors(verdict)
  const score = Math.max(0, Math.min(100, Number(reportData.risk_score ?? 0)))
  const moduleLabel = getModuleLabel(reportData.module)
  const classification = reportData.classification || verdict
  const createdDate = reportData.timestamp ? new Date(reportData.timestamp) : new Date()
  const formattedTime = Number.isNaN(createdDate.getTime())
    ? String(reportData.timestamp || new Date().toISOString())
    : createdDate.toLocaleString(undefined, {
        year: 'numeric',
        month: 'short',
        day: 'numeric',
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
      })
  const reportId =
    reportData.reportId ||
    `SA-${createdDate.getTime().toString(36).toUpperCase().slice(-8)}`

  const rawTarget = String(reportData.target || '—')
  const displayTarget =
    String(reportData.module || '').toLowerCase() === 'url'
      ? defangUrl(rawTarget)
      : rawTarget

  const redFlags = Array.isArray(reportData.redFlags) ? reportData.redFlags : []
  const actions = Array.isArray(reportData.recommendedActions)
    ? reportData.recommendedActions
    : []

  const flagsHtml =
    redFlags.length === 0
      ? `<div class="safe-notice">No threat red flags were detected during this automated assessment.</div>`
      : `<ul class="flag-list">${redFlags.map((flag) => `<li>${escapeHtml(flag)}</li>`).join('')}</ul>`

  const actionsHtml =
    actions.length > 0
      ? `<ol class="action-list">${actions.map((step) => `<li>${escapeHtml(step)}</li>`).join('')}</ol>`
      : `<p class="muted">Follow standard verification practices before clicking links, replying, or sharing personal data.</p>`

  const technicalHtml = buildTechnicalSection(reportData.module, reportData.details)

  const html = `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <title>ShieldAI Forensic Report — ${escapeHtml(reportId)}</title>
    <style>
      * { box-sizing: border-box; }
      body {
        margin: 0;
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, Arial, sans-serif;
        color: #0f172a;
        background: #f1f5f9;
        line-height: 1.5;
        -webkit-print-color-adjust: exact;
        print-color-adjust: exact;
      }
      .page {
        max-width: 820px;
        margin: 24px auto;
        background: #ffffff;
        border: 1px solid #cbd5e1;
        border-radius: 10px;
        overflow: hidden;
        box-shadow: 0 10px 28px rgba(15, 23, 42, 0.08);
      }
      .header {
        background: #0f172a;
        color: #f8fafc;
        padding: 22px 28px;
        display: flex;
        justify-content: space-between;
        align-items: flex-start;
        gap: 16px;
        border-bottom: 4px solid #06b6d4;
      }
      .brand {
        font-size: 20px;
        font-weight: 700;
        letter-spacing: -0.02em;
        margin: 0;
      }
      .brand-sub {
        font-size: 11px;
        color: #94a3b8;
        margin-top: 4px;
        text-transform: uppercase;
        letter-spacing: 0.08em;
      }
      .header-meta {
        text-align: right;
        font-size: 12px;
        color: #cbd5e1;
      }
      .header-meta div { margin-bottom: 2px; }
      .content { padding: 24px 28px; }
      .verdict-banner {
        display: flex;
        justify-content: space-between;
        align-items: center;
        gap: 16px;
        padding: 18px 20px;
        border-radius: 8px;
        border: 1px solid ${colors.border};
        background: ${colors.bg};
        margin-bottom: 18px;
      }
      .verdict-badge {
        display: inline-block;
        padding: 4px 12px;
        border-radius: 999px;
        font-size: 11px;
        font-weight: 700;
        letter-spacing: 0.06em;
        color: ${colors.text};
        border: 1px solid ${colors.border};
        background: #ffffff;
      }
      .classification {
        margin: 8px 0 0;
        font-size: 15px;
        font-weight: 600;
        color: #0f172a;
      }
      .score-wrap { text-align: right; min-width: 120px; }
      .score-num {
        font-size: 36px;
        font-weight: 800;
        line-height: 1;
        color: ${colors.text};
      }
      .score-den { font-size: 13px; color: #64748b; font-weight: 600; }
      .score-bar {
        margin-top: 8px;
        width: 120px;
        height: 8px;
        border-radius: 999px;
        background: #e2e8f0;
        overflow: hidden;
      }
      .score-fill {
        height: 100%;
        width: ${Math.max(2, score)}%;
        background: ${colors.bar};
      }
      .card {
        border: 1px solid #e2e8f0;
        border-radius: 8px;
        padding: 16px 18px;
        margin-bottom: 16px;
        break-inside: avoid;
      }
      h2 {
        margin: 0 0 10px;
        font-size: 12px;
        text-transform: uppercase;
        letter-spacing: 0.08em;
        color: #334155;
        border-bottom: 1px solid #e2e8f0;
        padding-bottom: 6px;
      }
      .mono-box {
        font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
        font-size: 12px;
        background: #f8fafc;
        border: 1px solid #e2e8f0;
        border-radius: 6px;
        padding: 10px 12px;
        word-break: break-all;
        color: #0f172a;
        margin-bottom: 6px;
      }
      .ocr-box {
        font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
        font-size: 11.5px;
        background: #f8fafc;
        border: 1px solid #e2e8f0;
        border-radius: 6px;
        padding: 10px 12px;
        white-space: pre-wrap;
        word-break: break-word;
        margin: 6px 0 0;
      }
      .summary-text { margin: 0 0 12px; font-size: 13.5px; color: #1e293b; }
      .sub-label {
        margin: 12px 0 6px;
        font-size: 11px;
        font-weight: 700;
        text-transform: uppercase;
        letter-spacing: 0.06em;
        color: #475569;
      }
      .action-list, .flag-list {
        margin: 6px 0 0;
        padding-left: 20px;
        font-size: 13px;
        color: #1e293b;
      }
      .action-list li, .flag-list li { margin-bottom: 5px; }
      .safe-notice {
        background: #ecfdf5;
        border: 1px solid #a7f3d0;
        color: #065f46;
        padding: 10px 12px;
        border-radius: 6px;
        font-size: 13px;
        font-weight: 500;
      }
      .meta-grid {
        display: grid;
        grid-template-columns: repeat(2, minmax(0, 1fr));
        gap: 10px;
      }
      .meta-item {
        background: #f8fafc;
        border: 1px solid #e2e8f0;
        border-radius: 6px;
        padding: 8px 10px;
      }
      .meta-label {
        display: block;
        font-size: 10px;
        text-transform: uppercase;
        letter-spacing: 0.06em;
        color: #64748b;
        font-weight: 700;
      }
      .meta-value {
        display: block;
        margin-top: 2px;
        font-size: 12px;
        font-weight: 600;
        color: #0f172a;
        word-break: break-word;
      }
      .tag-row { display: flex; flex-wrap: wrap; gap: 6px; }
      .tag {
        font-size: 11px;
        font-weight: 600;
        background: #fef3c7;
        color: #92400e;
        border: 1px solid #fde68a;
        padding: 2px 8px;
        border-radius: 999px;
      }
      .data-table {
        width: 100%;
        border-collapse: collapse;
        margin-top: 12px;
        font-size: 11.5px;
      }
      .data-table th, .data-table td {
        border: 1px solid #e2e8f0;
        padding: 6px 8px;
        text-align: left;
        vertical-align: top;
      }
      .data-table th {
        background: #f1f5f9;
        color: #334155;
        font-size: 10px;
        text-transform: uppercase;
        letter-spacing: 0.05em;
      }
      .pill {
        display: inline-block;
        padding: 1px 6px;
        border-radius: 999px;
        font-size: 9.5px;
        font-weight: 700;
      }
      .pill-pass { background: #ecfdf5; color: #047857; border: 1px solid #a7f3d0; }
      .pill-warning { background: #fffbeb; color: #b45309; border: 1px solid #fde68a; }
      .pill-fail { background: #fef2f2; color: #b91c1c; border: 1px solid #fecaca; }
      .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
      .muted { font-size: 12.5px; color: #64748b; margin: 0; }
      .footer {
        background: #f8fafc;
        border-top: 1px solid #e2e8f0;
        padding: 14px 28px;
        font-size: 11px;
        color: #64748b;
        display: flex;
        justify-content: space-between;
        gap: 12px;
      }
      .print-bar {
        max-width: 820px;
        margin: 16px auto 0;
        display: flex;
        justify-content: flex-end;
        gap: 8px;
      }
      .print-btn {
        background: #0f172a;
        color: #ffffff;
        border: none;
        border-radius: 6px;
        padding: 8px 14px;
        font-size: 12px;
        font-weight: 600;
        cursor: pointer;
      }
      @media print {
        body { background: #ffffff; }
        .print-bar { display: none; }
        .page {
          margin: 0;
          border: none;
          border-radius: 0;
          box-shadow: none;
          max-width: 100%;
        }
      }
    </style>
  </head>
  <body>
    <div class="print-bar">
      <button class="print-btn" onclick="window.print()">Print / Save as PDF</button>
    </div>
    <div class="page">
      <header class="header">
        <div>
          <h1 class="brand">ShieldAI &mdash; Digital Threat &amp; Forensics Report</h1>
          <div class="brand-sub">Multimodal Scam, Phishing &amp; Synthetic Media Threat Analyzer</div>
        </div>
        <div class="header-meta">
          <div><strong>Report ID:</strong> ${escapeHtml(reportId)}</div>
          <div><strong>Module:</strong> ${escapeHtml(moduleLabel)}</div>
          <div><strong>Generated:</strong> ${escapeHtml(formattedTime)}</div>
        </div>
      </header>

      <main class="content">
        <section class="verdict-banner">
          <div>
            <span class="verdict-badge">${escapeHtml(verdict)}</span>
            <p class="classification">${escapeHtml(classification)}</p>
          </div>
          <div class="score-wrap">
            <div><span class="score-num">${score}</span><span class="score-den"> / 100</span></div>
            <div class="score-bar"><div class="score-fill"></div></div>
          </div>
        </section>

        <section class="card">
          <h2>Scanned Target</h2>
          <div class="mono-box">${escapeHtml(displayTarget)}</div>
        </section>

        <section class="card">
          <h2>AI Threat Summary &amp; Recommended Actions</h2>
          <p class="summary-text">${escapeHtml(reportData.summary || 'No summary provided.')}</p>
          <p class="sub-label">Recommended Next Steps</p>
          ${actionsHtml}
        </section>

        <section class="card">
          <h2>Detected Red Flags (${redFlags.length})</h2>
          ${flagsHtml}
        </section>

        ${technicalHtml}
      </main>

      <footer class="footer">
        <span>Generated by ShieldAI Threat Analyzer &middot; Automated AI &amp; Threat Intelligence Assessment</span>
        <span>${escapeHtml(reportId)}</span>
      </footer>
    </div>
    <script>
      window.addEventListener('load', function () {
        setTimeout(function () { window.print(); }, 250);
      });
    </script>
  </body>
</html>`

  const reportWindow = window.open('', '_blank', 'width=920,height=760')
  if (!reportWindow) {
    window.alert('Popup blocked. Please allow popups for localhost:5173 to export the PDF report.')
    return
  }

  reportWindow.document.open()
  reportWindow.document.write(html)
  reportWindow.document.close()
  reportWindow.focus()
}
