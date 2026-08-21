"""SQLite database for NHIDS"""
import sqlite3, os, threading
from datetime import datetime

DB_PATH = os.path.join(os.path.dirname(__file__), '..', '..', 'netids.db')
_lock = threading.Lock()

def get_conn():
    # timeout=10: the default rollback-journal mode briefly exclusive-locks
    # the file while a writer commits. Alerts/detections can be written from
    # the DoS thread, the rootkit thread, and the main thread's periodic
    # refresh reads all around the same moment during a busy detection
    # session; without a timeout, sqlite3 raises "database is locked"
    # immediately instead of waiting the fraction of a second a commit
    # actually takes. WAL mode (set once in init_db) additionally lets reads
    # proceed concurrently with a writer, so this is a belt-and-suspenders
    # pair, not a workaround for one specific bug.
    conn = sqlite3.connect(DB_PATH, check_same_thread=False, timeout=10.0)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with _lock:
        conn = get_conn()
        conn.execute("PRAGMA journal_mode=WAL")
        c = conn.cursor()
        c.executescript("""
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            alert_id TEXT UNIQUE,
            timestamp TEXT,
            attack_type TEXT,
            detection_type TEXT,
            severity TEXT,
            confidence REAL,
            source_ip TEXT,
            dest_ip TEXT,
            protocol TEXT,
            model TEXT,
            acknowledged INTEGER DEFAULT 0,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS detections (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            detection_id TEXT UNIQUE,
            timestamp TEXT,
            attack_type TEXT,
            detection_type TEXT,
            confidence REAL,
            source_ip TEXT,
            dest_ip TEXT,
            protocol TEXT,
            model TEXT,
            severity TEXT,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            report_id TEXT,
            report_type TEXT,
            format TEXT,
            file_path TEXT,
            generated_at TEXT DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS settings (
            key TEXT PRIMARY KEY,
            value TEXT
        );
        INSERT OR IGNORE INTO settings VALUES ('theme','dark');
        INSERT OR IGNORE INTO settings VALUES ('buffer_size','10000');
        INSERT OR IGNORE INTO settings VALUES ('host_monitor','1');
        INSERT OR IGNORE INTO settings VALUES ('auto_capture','0');
        """)
        conn.commit()
        conn.close()

def insert_alert(alert: dict):
    with _lock:
        conn = get_conn()
        try:
            conn.execute("""
                INSERT OR IGNORE INTO alerts
                (alert_id,timestamp,attack_type,detection_type,severity,
                 confidence,source_ip,dest_ip,protocol,model)
                VALUES (:alert_id,:timestamp,:attack_type,:detection_type,:severity,
                        :confidence,:source_ip,:dest_ip,:protocol,:model)
            """, alert)
            conn.commit()
        finally:
            conn.close()

def insert_detection(det: dict):
    with _lock:
        conn = get_conn()
        try:
            conn.execute("""
                INSERT OR IGNORE INTO detections
                (detection_id,timestamp,attack_type,detection_type,
                 confidence,source_ip,dest_ip,protocol,model,severity)
                VALUES (:detection_id,:timestamp,:attack_type,:detection_type,
                        :confidence,:source_ip,:dest_ip,:protocol,:model,:severity)
            """, det)
            conn.commit()
        finally:
            conn.close()

def get_alerts(limit=500, unread_only=False):
    conn = get_conn()
    try:
        q = "SELECT * FROM alerts"
        if unread_only:
            q += " WHERE acknowledged=0"
        q += " ORDER BY id DESC LIMIT ?"
        rows = conn.execute(q, (limit,)).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()

def get_detections(limit=500):
    conn = get_conn()
    try:
        rows = conn.execute("SELECT * FROM detections ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()

def acknowledge_alert(alert_id: str):
    with _lock:
        conn = get_conn()
        try:
            conn.execute("UPDATE alerts SET acknowledged=1 WHERE alert_id=?", (alert_id,))
            conn.commit()
        finally:
            conn.close()

def acknowledge_all():
    with _lock:
        conn = get_conn()
        try:
            conn.execute("UPDATE alerts SET acknowledged=1")
            conn.commit()
        finally:
            conn.close()

def get_stats():
    conn = get_conn()
    try:
        row = conn.execute("""
            SELECT
                COUNT(*) AS total,
                SUM(CASE WHEN acknowledged=0 THEN 1 ELSE 0 END) AS unread,
                SUM(CASE WHEN severity='CRITICAL' THEN 1 ELSE 0 END) AS critical,
                SUM(CASE WHEN severity='HIGH' THEN 1 ELSE 0 END) AS high,
                SUM(CASE WHEN severity='MEDIUM' THEN 1 ELSE 0 END) AS medium,
                SUM(CASE WHEN severity='LOW' THEN 1 ELSE 0 END) AS low,
                SUM(CASE WHEN detection_type='DoS' THEN 1 ELSE 0 END) AS dos,
                SUM(CASE WHEN detection_type='Rootkit' THEN 1 ELSE 0 END) AS rootkit
            FROM alerts
        """).fetchone()
        return {k: int(row[k] or 0) for k in row.keys()}
    finally:
        conn.close()

def save_report(report_id, report_type, fmt, file_path):
    with _lock:
        conn = get_conn()
        try:
            conn.execute("INSERT INTO reports (report_id,report_type,format,file_path) VALUES (?,?,?,?)",
                         (report_id, report_type, fmt, file_path))
            conn.commit()
        finally:
            conn.close()

def get_reports():
    conn = get_conn()
    try:
        rows = conn.execute("SELECT * FROM reports ORDER BY id DESC").fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


# ── data-management helpers (clear logs / fresh start) ──────────────────────
def clear_alerts():
    """Delete every stored alert."""
    with _lock:
        conn = get_conn()
        try:
            conn.execute("DELETE FROM alerts")
            conn.commit()
        finally:
            conn.close()


def clear_detections():
    """Delete every stored detection log entry."""
    with _lock:
        conn = get_conn()
        try:
            conn.execute("DELETE FROM detections")
            conn.commit()
        finally:
            conn.close()


def clear_reports():
    """Delete the report history (the exported files on disk are kept)."""
    with _lock:
        conn = get_conn()
        try:
            conn.execute("DELETE FROM reports")
            conn.commit()
        finally:
            conn.close()


def reset_all():
    """Wipe alerts, detections and report history so the app starts as new."""
    with _lock:
        conn = get_conn()
        try:
            conn.executescript(
                "DELETE FROM alerts; DELETE FROM detections; DELETE FROM reports;")
            conn.commit()
        finally:
            conn.close()


init_db()
