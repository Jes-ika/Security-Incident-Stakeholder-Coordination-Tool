"""Database access: connection, schema, queries and the audit log."""
from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DB_PATH = ROOT / "data" / "incidents.db"
EVIDENCE_DIR = ROOT / "data" / "evidence"
SCHEMA_PATH = ROOT / "schema.sql"

SYSTEM = {"username": "system", "role": "System"}
GENESIS_HASH = "0" * 64

# Columns of `incident` that update_incident may change, and which of them hold JSON.
EDITABLE = {
    "title", "category", "severity", "status", "site", "occurred_at", "description", "suspects", "loss_value",
    "recovery_value", "legal_tags", "legal_confirmed_by", "legal_confirmed_at", "fir_number", "police_station",
    "fir_status", "assigned_to", "escalation_level",
}
JSON_COLUMNS = ("suspects", "legal_tags")


def now() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def connect() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db(conn: sqlite3.Connection) -> None:
    conn.executescript(SCHEMA_PATH.read_text(encoding="utf-8"))
    conn.commit()


def rows_as_dicts(cursor) -> list[dict]:
    return [dict(row) for row in cursor]


# ---------------------------------------------------------------- audit log

def _entry_hash(occurred_at, username, action, incident_id, details, prev_hash) -> str:
    text = f"{occurred_at}|{username}|{action}|{incident_id}|{details}|{prev_hash}"
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def audit(conn: sqlite3.Connection, user: dict, action: str, incident_id: int | None = None, **details) -> None:
    """Append one entry to the audit log.

    Each entry's hash covers the previous entry's hash, so editing or deleting
    an older entry breaks every hash after it.
    """
    last = conn.execute("SELECT entry_hash FROM audit_log ORDER BY log_id DESC LIMIT 1").fetchone()
    prev_hash = last["entry_hash"] if last else GENESIS_HASH
    occurred_at = now()
    payload = json.dumps(details, sort_keys=True, default=str)
    entry_hash = _entry_hash(occurred_at, user["username"], action, incident_id, payload, prev_hash)
    conn.execute(
        "INSERT INTO audit_log (occurred_at, username, role, action, incident_id, details, prev_hash, entry_hash)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (occurred_at, user["username"], user["role"], action, incident_id, payload, prev_hash, entry_hash),
    )
    conn.commit()


def verify_audit_log(conn: sqlite3.Connection) -> list[int]:
    """log_ids at which the audit chain no longer matches."""
    broken, prev = [], GENESIS_HASH
    for row in conn.execute("SELECT * FROM audit_log ORDER BY log_id"):
        expected = _entry_hash(row["occurred_at"], row["username"], row["action"], row["incident_id"], row["details"], prev)
        if expected != row["entry_hash"] or row["prev_hash"] != prev:
            broken.append(row["log_id"])
        prev = row["entry_hash"]
    return broken


def audit_log(conn: sqlite3.Connection, limit: int = 300) -> list[dict]:
    rows = rows_as_dicts(conn.execute("SELECT * FROM audit_log ORDER BY log_id DESC LIMIT ?", (limit,)))
    for row in rows:
        row["details"] = ", ".join(f"{k}={v}" for k, v in json.loads(row["details"]).items())
    return rows


# ---------------------------------------------------------------- incidents

def _decode(row) -> dict | None:
    if row is None:
        return None
    incident = dict(row)
    for column in JSON_COLUMNS:
        incident[column] = json.loads(incident[column])
    return incident


def get_incident(conn: sqlite3.Connection, incident_id: int) -> dict | None:
    return _decode(conn.execute("SELECT * FROM incident WHERE incident_id = ?", (incident_id,)).fetchone())


def incidents(conn: sqlite3.Connection) -> list[dict]:
    return [_decode(row) for row in conn.execute("SELECT * FROM incident ORDER BY incident_id DESC")]


def create_incident(conn: sqlite3.Connection, user: dict, **fields) -> int:
    row = {
        "title": fields["title"],
        "category": fields["category"],
        "severity": fields["severity"],
        "status": fields.get("status", "Open"),
        "site": fields["site"],
        "occurred_at": fields["occurred_at"],
        "reported_at": fields.get("reported_at", now()),
        "reported_by": user["username"],
        "description": fields["description"],
        "suspects": json.dumps(list(fields.get("suspects", []))),
        "loss_value": fields.get("loss_value"),
        "recovery_value": fields.get("recovery_value", 0),
        "legal_tags": json.dumps(list(fields.get("legal_tags", []))),
        "legal_confirmed_by": fields.get("legal_confirmed_by"),
        "legal_confirmed_at": fields.get("legal_confirmed_at"),
        "fir_number": fields.get("fir_number"),
        "police_station": fields.get("police_station"),
        "fir_status": fields.get("fir_status", "Not filed"),
        "assigned_to": fields.get("assigned_to"),
        "escalation_level": 0,
        "updated_at": now(),
    }
    columns = ", ".join(row)
    marks = ", ".join("?" * len(row))
    cur = conn.execute(f"INSERT INTO incident ({columns}) VALUES ({marks})", list(row.values()))
    conn.commit()
    return cur.lastrowid


def update_incident(conn: sqlite3.Connection, user: dict, incident_id: int, **changes) -> None:
    unknown = set(changes) - EDITABLE
    if unknown:
        raise ValueError(f"update_incident cannot change: {sorted(unknown)}")
    stored = {key: json.dumps(value) if key in JSON_COLUMNS else value for key, value in changes.items()}
    assignments = ", ".join(f"{key} = ?" for key in stored)
    conn.execute(
        f"UPDATE incident SET {assignments}, updated_at = ? WHERE incident_id = ?",
        [*stored.values(), now(), incident_id],
    )
    conn.commit()
    audit(conn, user, "incident.updated", incident_id, changed={key: changes[key] for key in changes})


def add_note(conn: sqlite3.Connection, user: dict, incident_id: int, text: str) -> None:
    conn.execute(
        "INSERT INTO incident_note (incident_id, author, role, created_at, text) VALUES (?, ?, ?, ?, ?)",
        (incident_id, user["username"], user["role"], now(), text.strip()),
    )
    conn.commit()
    audit(conn, user, "note.added", incident_id)


def notes(conn: sqlite3.Connection, incident_id: int) -> list[dict]:
    return rows_as_dicts(
        conn.execute("SELECT * FROM incident_note WHERE incident_id = ? ORDER BY note_id", (incident_id,))
    )


# ---------------------------------------------------------------- users and notifications

def users(conn: sqlite3.Connection, include_inactive: bool = False) -> list[dict]:
    sql = "SELECT user_id, username, full_name, role, email, is_active, created_at FROM app_user"
    if not include_inactive:
        sql += " WHERE is_active = 1"
    return rows_as_dicts(conn.execute(sql + " ORDER BY user_id"))


def notifications(conn: sqlite3.Connection, username: str) -> list[dict]:
    return rows_as_dicts(
        conn.execute("SELECT * FROM notification WHERE username = ? ORDER BY notification_id DESC", (username,))
    )


def mark_notifications_read(conn: sqlite3.Connection, username: str) -> None:
    conn.execute("UPDATE notification SET is_read = 1 WHERE username = ?", (username,))
    conn.commit()
