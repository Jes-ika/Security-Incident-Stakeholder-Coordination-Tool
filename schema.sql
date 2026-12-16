-- Security Incident & Stakeholder Coordination Tool: SQLite schema.
--
--   app_user ──────┐ signs in and is known by a role
--   incident ──────┤ the case; sensitive columns are hidden per role by rbac.py
--   incident_note ─┤
--   evidence ──────┴─ custody_event   hash-chained log of who held what, when, why
--   escalation_rule ─ escalation ─ notification
--   audit_log        append-only; each entry hashes the previous one
--   legal_tag_map    incident category -> BNS section (old IPC kept for reference)

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS app_user (
    user_id       INTEGER PRIMARY KEY,
    username      TEXT NOT NULL UNIQUE,
    full_name     TEXT NOT NULL,
    role          TEXT NOT NULL CHECK (role IN ('Admin', 'Security', 'HR', 'Legal', 'Finance', 'IT', 'Ops')),
    email         TEXT,
    password_hash TEXT NOT NULL,      -- pbkdf2_sha256$iterations$salt_hex$digest_hex
    is_active     INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
    created_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS incident (
    incident_id        INTEGER PRIMARY KEY,
    title              TEXT NOT NULL,
    category           TEXT NOT NULL,
    severity           TEXT NOT NULL CHECK (severity IN ('Low', 'Medium', 'High', 'Critical')),
    status             TEXT NOT NULL CHECK (status IN ('Open', 'Under investigation', 'Contained', 'Closed')),
    site               TEXT NOT NULL,
    occurred_at        TEXT NOT NULL,
    reported_at        TEXT NOT NULL,
    reported_by        TEXT NOT NULL,
    description        TEXT NOT NULL,
    suspects           TEXT NOT NULL DEFAULT '[]',   -- JSON list; visible to Security, HR and Admin only
    loss_value         REAL,
    recovery_value     REAL NOT NULL DEFAULT 0,
    legal_tags         TEXT NOT NULL DEFAULT '[]',   -- JSON list of BNS sections suggested for the category
    legal_confirmed_by TEXT,                         -- NULL until Legal confirms the tags
    legal_confirmed_at TEXT,
    fir_number         TEXT,
    police_station     TEXT,
    fir_status         TEXT NOT NULL DEFAULT 'Not filed' CHECK (fir_status IN ('Not filed', 'Draft ready', 'Filed', 'Charge-sheet filed')),
    assigned_to        TEXT,
    escalation_level   INTEGER NOT NULL DEFAULT 0,
    updated_at         TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS incident_note (
    note_id     INTEGER PRIMARY KEY,
    incident_id INTEGER NOT NULL REFERENCES incident(incident_id),
    author      TEXT NOT NULL,
    role        TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    text        TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS legal_tag_map (
    map_id      INTEGER PRIMARY KEY,
    category    TEXT NOT NULL,
    section     TEXT NOT NULL,        -- BNS section; IT Act / DPDP Act for cyber categories
    offence     TEXT NOT NULL,
    former_law  TEXT NOT NULL,        -- the old IPC section, for reference only
    applies_when TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS evidence (
    evidence_id     INTEGER PRIMARY KEY,
    incident_id     INTEGER NOT NULL REFERENCES incident(incident_id),
    evidence_type   TEXT NOT NULL,
    label           TEXT NOT NULL,
    description     TEXT NOT NULL DEFAULT '',
    stored_path     TEXT,             -- NULL for a physical item recorded without a photo
    sha256          TEXT NOT NULL,    -- hash of the file, or of the seal record for a physical item
    seal_number     TEXT,
    collected_by    TEXT NOT NULL,
    collected_at    TEXT NOT NULL,
    source_location TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS custody_event (
    event_id    INTEGER PRIMARY KEY,
    evidence_id INTEGER NOT NULL REFERENCES evidence(evidence_id),
    seq         INTEGER NOT NULL,
    occurred_at TEXT NOT NULL,
    actor       TEXT NOT NULL,
    action      TEXT NOT NULL,
    from_party  TEXT NOT NULL DEFAULT '',
    to_party    TEXT NOT NULL DEFAULT '',
    location    TEXT NOT NULL DEFAULT '',
    purpose     TEXT NOT NULL DEFAULT '',
    prev_hash   TEXT NOT NULL,
    event_hash  TEXT NOT NULL,
    UNIQUE (evidence_id, seq)
);

CREATE TABLE IF NOT EXISTS escalation_rule (
    rule_id   INTEGER PRIMARY KEY,
    name      TEXT NOT NULL,
    field     TEXT NOT NULL,
    op        TEXT NOT NULL,
    value     TEXT NOT NULL,
    targets   TEXT NOT NULL,          -- JSON list of roles to notify
    level     INTEGER NOT NULL,
    message   TEXT NOT NULL,
    is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1))
);

CREATE TABLE IF NOT EXISTS escalation (
    escalation_id   INTEGER PRIMARY KEY,
    incident_id     INTEGER NOT NULL REFERENCES incident(incident_id),
    rule_id         INTEGER REFERENCES escalation_rule(rule_id),
    level           INTEGER NOT NULL,
    triggered_at    TEXT NOT NULL,
    triggered_by    TEXT NOT NULL,
    message         TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'Pending' CHECK (status IN ('Pending', 'Acknowledged')),
    acknowledged_by TEXT,
    acknowledged_at TEXT
);

CREATE TABLE IF NOT EXISTS notification (
    notification_id INTEGER PRIMARY KEY,
    username        TEXT NOT NULL,
    incident_id     INTEGER REFERENCES incident(incident_id),
    message         TEXT NOT NULL,
    created_at      TEXT NOT NULL,
    is_read         INTEGER NOT NULL DEFAULT 0 CHECK (is_read IN (0, 1))
);

CREATE TABLE IF NOT EXISTS audit_log (
    log_id      INTEGER PRIMARY KEY,
    occurred_at TEXT NOT NULL,
    username    TEXT NOT NULL,
    role        TEXT NOT NULL,
    action      TEXT NOT NULL,
    incident_id INTEGER,
    details     TEXT NOT NULL,        -- JSON
    prev_hash   TEXT NOT NULL,
    entry_hash  TEXT NOT NULL
);
