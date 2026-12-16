"""Evidence vault with a hash-chained custody log.

Two different protections, often confused:

* A SHA-256 of a file shows its bytes are the same as the bytes that were
  collected. It does not show where they came from, and it does not make
  anything admissible in court. In India, admissibility of an electronic record
  rests on the certificate under section 63 of the Bharatiya Sakshya Adhiniyam,
  2023 (formerly section 65B of the Evidence Act), which Legal prepares.
* A custody log shows who held the evidence, when and why. Each event's hash
  includes the previous event's hash, and the first is anchored to the
  evidence's own hash, so editing or deleting an earlier event breaks every
  hash after it.

Known limit: deleting the *last* event of a chain cannot be detected from the
hashes alone. Export the log somewhere else (to Legal, as a signed copy) if
that matters.
"""
from __future__ import annotations

import hashlib
import io
import re
import sqlite3
from pathlib import Path

import pandas as pd

import db

CHUNK_SIZE = 1 << 20


def sha256_file(path: str | Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(CHUNK_SIZE), b""):
            digest.update(chunk)
    return digest.hexdigest()


def event_hash(seq, occurred_at, actor, action, from_party, to_party, location, purpose, prev_hash) -> str:
    parts = [seq, occurred_at, actor, action, from_party, to_party, location, purpose]
    text = "|".join(str(part or "") for part in parts) + "|" + prev_hash
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def items(conn: sqlite3.Connection, incident_id: int | None = None) -> list[dict]:
    sql = "SELECT * FROM evidence"
    params: tuple = ()
    if incident_id is not None:
        sql += " WHERE incident_id = ?"
        params = (incident_id,)
    return db.rows_as_dicts(conn.execute(sql + " ORDER BY evidence_id", params))


def add_evidence(conn: sqlite3.Connection, user: dict, incident_id: int, evidence_type: str, label: str,
                 source_location: str = "", description: str = "", seal_number: str | None = None,
                 filename: str | None = None, content: bytes | None = None) -> int:
    """Record one piece of evidence and its first custody event. Returns the evidence id."""
    if filename and content is not None:
        digest = hashlib.sha256(content).hexdigest()
    else:
        # No file: anchor the chain to the seal record instead.
        digest = hashlib.sha256(f"seal:{seal_number}|{label}|{description}".encode("utf-8")).hexdigest()
    cur = conn.execute(
        "INSERT INTO evidence (incident_id, evidence_type, label, description, stored_path, sha256, seal_number,"
        " collected_by, collected_at, source_location) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (incident_id, evidence_type, label, description, None, digest, seal_number, user["username"], db.now(),
         source_location),
    )
    evidence_id = cur.lastrowid
    if filename and content is not None:
        db.EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
        safe_name = re.sub(r"[^A-Za-z0-9._-]+", "_", Path(filename).name)
        path = db.EVIDENCE_DIR / f"{evidence_id:04d}_{safe_name}"
        path.write_bytes(content)
        conn.execute("UPDATE evidence SET stored_path = ? WHERE evidence_id = ?", (str(path), evidence_id))
    conn.commit()
    db.audit(conn, user, "evidence.added", incident_id, evidence_id=evidence_id, label=label, sha256=digest)
    add_custody_event(conn, user, evidence_id, "Collected", source_location, user["username"],
                      source_location, "Initial collection")
    return evidence_id


def add_custody_event(conn: sqlite3.Connection, user: dict, evidence_id: int, action: str, from_party: str,
                      to_party: str, location: str, purpose: str, occurred_at: str | None = None) -> int:
    """Append one custody event. Its hash depends on the evidence hash and every event before it."""
    evidence = conn.execute("SELECT * FROM evidence WHERE evidence_id = ?", (evidence_id,)).fetchone()
    last = conn.execute(
        "SELECT seq, event_hash FROM custody_event WHERE evidence_id = ? ORDER BY seq DESC LIMIT 1", (evidence_id,)
    ).fetchone()
    seq = last["seq"] + 1 if last else 1
    prev_hash = last["event_hash"] if last else evidence["sha256"]
    occurred_at = occurred_at or db.now()
    digest = event_hash(seq, occurred_at, user["username"], action, from_party, to_party, location, purpose, prev_hash)
    cur = conn.execute(
        "INSERT INTO custody_event (evidence_id, seq, occurred_at, actor, action, from_party, to_party, location,"
        " purpose, prev_hash, event_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (evidence_id, seq, occurred_at, user["username"], action, from_party or "", to_party or "", location or "",
         purpose or "", prev_hash, digest),
    )
    conn.commit()
    db.audit(conn, user, "custody.event_added", evidence["incident_id"], evidence_id=evidence_id, seq=seq,
             custody_action=action)
    return cur.lastrowid


def custody_events(conn: sqlite3.Connection, evidence_id: int) -> list[dict]:
    return db.rows_as_dicts(conn.execute(
        "SELECT * FROM custody_event WHERE evidence_id = ? ORDER BY seq", (evidence_id,)
    ))


def verify(conn: sqlite3.Connection, evidence_id: int) -> dict:
    """Re-hash the file and recompute the whole chain. Says exactly what, if anything, is wrong."""
    evidence = conn.execute("SELECT * FROM evidence WHERE evidence_id = ?", (evidence_id,)).fetchone()
    events = custody_events(conn, evidence_id)

    if not evidence["stored_path"]:
        file_status = "No file (physical item)"
    elif not Path(evidence["stored_path"]).exists():
        file_status = "File missing"
    elif sha256_file(evidence["stored_path"]) != evidence["sha256"]:
        file_status = "File changed since collection"
    else:
        file_status = "Intact"

    broken_at, prev = None, evidence["sha256"]
    for position, event in enumerate(events, start=1):
        expected = event_hash(event["seq"], event["occurred_at"], event["actor"], event["action"],
                              event["from_party"], event["to_party"], event["location"], event["purpose"], prev)
        if event["seq"] != position or event["prev_hash"] != prev or expected != event["event_hash"]:
            broken_at = event["seq"]
            break
        prev = event["event_hash"]

    file_ok = file_status in ("Intact", "No file (physical item)")
    return {
        "evidence_id": evidence_id,
        "label": evidence["label"],
        "sha256": evidence["sha256"],
        "file_status": file_status,
        "chain_status": "Intact" if broken_at is None else f"Broken at event {broken_at}",
        "events": len(events),
        "broken_at": broken_at,
        "overall": "Intact" if file_ok and broken_at is None else "Check needed",
    }


def custody_log(conn: sqlite3.Connection, incident_id: int | None = None) -> pd.DataFrame:
    """Every custody event, with the evidence it belongs to, as one table for export."""
    sql = (
        "SELECT c.evidence_id, c.seq, c.occurred_at, c.actor, c.action, c.from_party, c.to_party, c.location,"
        " c.purpose, c.prev_hash, c.event_hash, e.incident_id, e.label, e.evidence_type, e.sha256 AS evidence_sha256"
        " FROM custody_event c JOIN evidence e ON e.evidence_id = c.evidence_id"
    )
    params: tuple = ()
    if incident_id is not None:
        sql += " WHERE e.incident_id = ?"
        params = (incident_id,)
    frame = pd.read_sql_query(sql + " ORDER BY c.evidence_id, c.seq", conn, params=params)
    return frame.rename(columns={
        "evidence_id": "Evidence", "seq": "Step", "occurred_at": "When", "actor": "By", "action": "Action",
        "from_party": "From", "to_party": "To", "location": "Where", "purpose": "Why", "prev_hash": "Previous hash",
        "event_hash": "Event hash", "incident_id": "Incident", "label": "Evidence label",
        "evidence_type": "Evidence type", "evidence_sha256": "Evidence SHA-256",
    })


def export_incident_pack(conn: sqlite3.Connection, incident_id: int) -> str:
    """Everything known about an incident as one Markdown document, unredacted."""

    def join(values: list[str]) -> str:
        return ", ".join(values) if values else "none recorded"

    incident = db.get_incident(conn, incident_id)
    if incident is None:
        raise ValueError(f"No incident {incident_id}")
    legal_line = f"- Legal tags: {join(incident['legal_tags'])}"
    if not incident["legal_confirmed_by"]:
        legal_line += " (suggestions, not yet confirmed by Legal)"
    fir_line = f"- FIR: {incident['fir_status']}"
    if incident["fir_number"]:
        fir_line += f", number {incident['fir_number']}, {incident['police_station']}"
    lines = [
        f"# Incident {incident_id}: {incident['title']}", "",
        f"- Category: {incident['category']}",
        f"- Severity: {incident['severity']}",
        f"- Status: {incident['status']}",
        f"- Site: {incident['site']}",
        f"- Occurred: {incident['occurred_at']}",
        f"- Reported: {incident['reported_at']} by {incident['reported_by']}",
        f"- Assigned to: {incident['assigned_to'] or 'unassigned'}",
        f"- Employees and parties involved: {join(incident['suspects'])}",
        f"- Loss value: {incident['loss_value'] if incident['loss_value'] is not None else 'not stated'}",
        f"- Recovered: {incident['recovery_value']}",
        legal_line,
        fir_line,
        "", "## What happened", "", incident["description"], "",
    ]
    for note in db.notes(conn, incident_id):
        lines += [f"*{note['created_at']}, {note['author']} ({note['role']})*: {note['text']}", ""]
    lines += ["## Evidence", "", "| # | Type | Label | Collected by | Collected at | SHA-256 |", "|---|---|---|---|---|---|"]
    evidence_rows = items(conn, incident_id)
    for item in evidence_rows:
        lines.append(f"| {item['evidence_id']} | {item['evidence_type']} | {item['label']} | {item['collected_by']} "
                     f"| {item['collected_at']} | `{item['sha256']}` |")
    for item in evidence_rows:
        lines += ["", f"## Custody log: {item['label']}", "",
                  "| Step | When | By | Action | From | To | Where | Why | Event hash |", "|---|---|---|---|---|---|---|---|---|"]
        for event in custody_events(conn, item["evidence_id"]):
            lines.append(f"| {event['seq']} | {event['occurred_at']} | {event['actor']} | {event['action']} "
                         f"| {event['from_party']} | {event['to_party']} | {event['location']} | {event['purpose']} "
                         f"| `{event['event_hash']}` |")
    lines += ["", f"Exported {db.now()}. A hash shows the bytes are unchanged; it is not proof of admissibility."]
    return "\n".join(lines)


def to_csv_bytes(frame: pd.DataFrame) -> bytes:
    buffer = io.StringIO()
    frame.to_csv(buffer, index=False)
    return buffer.getvalue().encode("utf-8")
