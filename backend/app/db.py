from contextlib import closing
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
from typing import Any

DB_PATH = Path(__file__).resolve().parent.parent / "shieldai_history.db"
VALID_MODULES = {"scam", "url", "deepfake"}


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=10.0)
    conn.row_factory = sqlite3.Row
    return conn


def _normalize_verdict(verdict: str) -> str:
    cleaned = (verdict or "").strip().upper()
    if cleaned in {"HIGH RISK", "HIGH_RISK"}:
        return "HIGH RISK"
    if cleaned == "SUSPICIOUS":
        return "SUSPICIOUS"
    return "SAFE"


def _compact_summary(text: str, max_len: int = 200) -> str:
    collapsed = " ".join((text or "").split())
    if len(collapsed) <= max_len:
        return collapsed
    return collapsed[: max_len - 1].rstrip() + "…"


def init_db() -> None:
    """Create the SQLite database and scan_history table if they do not exist."""
    with closing(_connect()) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                module TEXT NOT NULL,
                input_summary TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                verdict TEXT NOT NULL,
                classification TEXT NOT NULL,
                summary TEXT NOT NULL,
                red_flags_json TEXT NOT NULL,
                details_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_scan_history_created ON scan_history(id DESC)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_scan_history_module ON scan_history(module)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_scan_history_verdict ON scan_history(verdict)"
        )
        conn.commit()


def save_scan(
    module: str,
    input_summary: str,
    risk_score: int,
    verdict: str,
    classification: str,
    summary: str,
    red_flags: list[str] | None = None,
    details: dict[str, Any] | None = None,
) -> int:
    """Persist a completed scan record and return its inserted ID."""
    init_db()
    normalized_module = (module or "").strip().lower()
    if normalized_module not in VALID_MODULES:
        raise ValueError(f"Unsupported module '{module}'")

    normalized_verdict = _normalize_verdict(verdict)
    clamped_score = max(0, min(100, int(risk_score)))
    created_at = datetime.now(timezone.utc).isoformat()
    red_flags_json = json.dumps(red_flags or [], ensure_ascii=False)
    details_json = json.dumps(details or {}, ensure_ascii=False)

    with closing(_connect()) as conn:
        cur = conn.execute(
            """
            INSERT INTO scan_history (
                module,
                input_summary,
                risk_score,
                verdict,
                classification,
                summary,
                red_flags_json,
                details_json,
                created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                normalized_module,
                _compact_summary(input_summary),
                clamped_score,
                normalized_verdict,
                (classification or "").strip(),
                (summary or "").strip(),
                red_flags_json,
                details_json,
                created_at,
            ),
        )
        conn.commit()
        return int(cur.lastrowid)


def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
    try:
        red_flags = json.loads(row["red_flags_json"]) if row["red_flags_json"] else []
    except json.JSONDecodeError:
        red_flags = []
    try:
        details = json.loads(row["details_json"]) if row["details_json"] else {}
    except json.JSONDecodeError:
        details = {}

    return {
        "id": row["id"],
        "module": row["module"],
        "input_summary": row["input_summary"],
        "risk_score": row["risk_score"],
        "verdict": row["verdict"],
        "classification": row["classification"],
        "summary": row["summary"],
        "red_flags": red_flags,
        "details": details,
        "created_at": row["created_at"],
    }


def get_scans(
    module: str | None = None,
    verdict: str | None = None,
    q: str | None = None,
    limit: int = 50,
) -> list[dict[str, Any]]:
    """Fetch newest scan history rows with optional filtering."""
    init_db()
    safe_limit = max(1, min(200, int(limit or 50)))
    conditions: list[str] = []
    params: list[Any] = []

    if module and module.strip().lower() in VALID_MODULES:
        conditions.append("module = ?")
        params.append(module.strip().lower())

    if verdict and verdict.strip().lower() != "all":
        conditions.append("verdict = ?")
        params.append(_normalize_verdict(verdict))

    if q and q.strip():
        pattern = f"%{q.strip()}%"
        conditions.append(
            "(input_summary LIKE ? OR classification LIKE ? OR summary LIKE ? OR red_flags_json LIKE ?)"
        )
        params.extend([pattern, pattern, pattern, pattern])

    where_clause = f"WHERE {' AND '.join(conditions)}" if conditions else ""
    query = f"SELECT * FROM scan_history {where_clause} ORDER BY id DESC LIMIT ?"
    params.append(safe_limit)

    with closing(_connect()) as conn:
        rows = conn.execute(query, params).fetchall()
    return [_row_to_dict(row) for row in rows]


def get_stats() -> dict[str, Any]:
    """Return aggregate threat metrics and per-module scan counts."""
    init_db()
    with closing(_connect()) as conn:
        summary_row = conn.execute(
            """
            SELECT
                COUNT(*) AS total_scans,
                SUM(CASE WHEN verdict = 'HIGH RISK' THEN 1 ELSE 0 END) AS high_risk_count,
                SUM(CASE WHEN verdict = 'SUSPICIOUS' THEN 1 ELSE 0 END) AS suspicious_count,
                SUM(CASE WHEN verdict = 'SAFE' THEN 1 ELSE 0 END) AS safe_count,
                AVG(risk_score) AS avg_risk_score
            FROM scan_history
            """
        ).fetchone()
        module_rows = conn.execute(
            "SELECT module, COUNT(*) AS cnt FROM scan_history GROUP BY module"
        ).fetchall()

    by_module = {"scam": 0, "url": 0, "deepfake": 0}
    for row in module_rows:
        mod = row["module"]
        if mod in by_module:
            by_module[mod] = int(row["cnt"])

    avg_raw = summary_row["avg_risk_score"] if summary_row else None
    return {
        "total_scans": int(summary_row["total_scans"] or 0) if summary_row else 0,
        "high_risk_count": int(summary_row["high_risk_count"] or 0) if summary_row else 0,
        "suspicious_count": int(summary_row["suspicious_count"] or 0) if summary_row else 0,
        "safe_count": int(summary_row["safe_count"] or 0) if summary_row else 0,
        "avg_risk_score": round(float(avg_raw), 1) if avg_raw is not None else 0.0,
        "by_module": by_module,
    }


def delete_scan(scan_id: int) -> bool:
    """Delete a single scan record by ID; return True if a row was removed."""
    init_db()
    with closing(_connect()) as conn:
        cur = conn.execute("DELETE FROM scan_history WHERE id = ?", (scan_id,))
        conn.commit()
        return cur.rowcount > 0


def clear_all_scans() -> int:
    """Delete all records from scan_history and return the number deleted."""
    init_db()
    with closing(_connect()) as conn:
        cur = conn.execute("DELETE FROM scan_history")
        conn.commit()
        return int(cur.rowcount)
