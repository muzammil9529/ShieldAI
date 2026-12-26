# ShieldAI — Multimodal Scam, Phishing & Deepfake Threat Analyzer

ShieldAI is a full-stack AI-powered cybersecurity web application designed to detect and explain modern digital threats across SMS/screenshots, suspicious URLs, and AI-generated media. Built with a modular FastAPI backend, a dark-themed React/Vite dashboard, and persistent SQLite scan history.

## Key Features

- **Module 1 — Scam & Screenshot Analyzer:** Multimodal analysis of text messages and uploaded screenshots (OCR + social engineering detection) calibrated for Indian telecom patterns (TRAI DLT headers and official domains), with one-click demo presets.
- **Module 2 — Phishing URL Scanner:** Hybrid threat detection combining **VirusTotal API** intelligence, local URL heuristics (typosquatting, high-risk TLDs, raw IP checks, unencrypted HTTP), and **Google Gemini** threat summaries.
- **Module 3 — Deepfake & AI Media Forensics:** Two-layer image forensics pipeline using **Pillow** (EXIF, camera tags, C2PA/AI-generator metadata extraction) and **Gemini Vision** (visual artifact and manipulation analysis).
- **Live Dashboard & SQLite History:** Persistent cross-session scan logging (`sqlite3`) with KPI metrics, module distribution bar, search/filter controls, and per-scan deletion.
- **Forensic PDF Report Export:** One-click printable incident report generation for any live or historical scan.

## Tech Stack

- **Frontend:** React, Vite, CSS (Dark Security Dashboard)
- **Backend:** Python, FastAPI, Uvicorn, Pillow
- **AI & Threat Intelligence:** Google Gemini API, VirusTotal API v3
- **Database:** SQLite (`sqlite3`)

## Project Structure

```text
ShieldAI/
├── backend/
│   ├── app/
│   │   ├── main.py
│   │   ├── db.py
│   │   ├── models/
│   │   ├── routes/        # scam_scan, url_scan, deepfake_scan, history
│   │   └── services/      # scam_analyzer, url_scanner, deepfake_analyzer
│   ├── .env.example
│   └── requirements.txt
└── frontend/
    └── src/
        ├── App.jsx
        ├── components/    # ScamAnalyzer, UrlScanner, DeepfakeAnalyzer, DashboardHistory
        └── utils/         # exportReport.js
```

## Local Setup

### 1. Backend
```bash
cd backend
python -m venv venv
.\venv\Scripts\activate
pip install -r requirements.txt
```
Create a `backend/.env` file using `backend/.env.example`:
```env
GEMINI_API_KEY=your_gemini_api_key
VIRUSTOTAL_API_KEY=your_virustotal_api_key
```
Run the FastAPI server:
```bash
uvicorn app.main:app --reload
```

### 2. Frontend
```bash
cd frontend
npm install
npm run dev
```
Open `http://localhost:5173` in your browser.

## Author
Built by **Shaikh Muzammil Hashmi**
yahi wala kya
