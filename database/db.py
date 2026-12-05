import json
import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent / "vulnex.db"


def get_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def initialize_database():
    with get_connection() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target TEXT NOT NULL,
                scanned_at TEXT NOT NULL,
                status_code INTEGER,
                server TEXT,
                findings_json TEXT NOT NULL
            )
        """)
        conn.commit()


def save_scan(result):
    findings = [finding.to_dict() for finding in result.findings]
    with get_connection() as conn:
        conn.execute(
            "INSERT INTO scans (target, scanned_at, status_code, server, findings_json) "
            "VALUES (?, ?, ?, ?, ?)",
            (result.target, result.scanned_at, result.status_code,
             result.server, json.dumps(findings)),
        )
        conn.commit()


def get_recent_scans(limit=20):
    with get_connection() as conn:
        return conn.execute(
            "SELECT id, target, scanned_at, status_code, server, findings_json "
            "FROM scans ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
