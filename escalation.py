"""Escalation rules: when an incident must be pushed up instead of waiting for someone to notice.

A rule is a condition on the incident (severity, loss value, people involved,
category, FIR status, or time open), the roles to notify, and the escalation
level it raises the incident to. Rules are re-checked whenever an incident is
created or changed, and the SLA rule is re-checked on every app run.

Each rule fires at most once per incident, so a rule cannot spam the same
people twice.
"""
from __future__ import annotations

import json
import sqlite3
from collections import defaultdict
from datetime import datetime, timedelta

import db

SEVERITY_RANK = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}
LEVEL_NAMES = {0: "reported", 1: "security lead", 2: "security manager", 3: "group security head", 4: "leadership"}

# name, field, op, value, roles to notify, level, message
DEFAULT_RULES = [
    ("Critical incident", "severity", "at_least", "Critical", ["Security", "Admin"], 2,
     "{code} {title} is a {severity} incident and goes to the security manager now."),
    ("Large loss", "loss_value", "gte", "100000", ["Security", "Finance", "Admin"], 3,
     "{code} {title}: the loss passed Rs 1,00,000. Finance and the group security head are notified."),
    ("Employee involved", "suspects", "not_empty", "", ["HR"], 1,
     "{code} {title} involves an employee. HR is notified for the disciplinary process."),
    ("Cyber or data incident", "category", "in", '["Data breach", "Cyber intrusion"]', ["IT", "Security"], 2,
     "{code} {title} is a cyber or data incident. The IT lead is notified."),
    ("FIR filed", "fir_status", "equals", "Filed", ["Legal", "Admin"], 1,
     "An FIR was filed for {code} {title}. Legal is notified."),
    ("SLA breached", "sla_overdue", "is_true", '{"Critical": 4, "High": 12, "Medium": 24, "Low": 72}',
     ["Security", "Admin"], 0,
     "{code} {title} has been open longer than the {severity} limit of {sla} hours and moves up one level."),
]

SLA_FIELD = "sla_overdue"

# A stand-in incident used only to check that an edited rule can still be read.
SAMPLE_INCIDENT = {
    "incident_id": 0, "title": "sample", "severity": "Medium", "status": "Open", "loss_value": 0, "suspects": [],
    "category": "Other", "fir_status": "Not filed", "reported_at": "2000-01-01 00:00:00", "escalation_level": 0,
}


def load_rules(conn: sqlite3.Connection) -> None:
    if conn.execute("SELECT COUNT(*) FROM escalation_rule").fetchone()[0]:
        return
    conn.executemany(
        "INSERT INTO escalation_rule (name, field, op, value, targets, level, message) VALUES (?, ?, ?, ?, ?, ?, ?)",
        [(name, field, op, value, json.dumps(targets), level, message)
         for name, field, op, value, targets, level, message in DEFAULT_RULES],
    )
    conn.commit()


def rules(conn: sqlite3.Connection, active_only: bool = False) -> list[dict]:
    sql = "SELECT * FROM escalation_rule"
    if active_only:
        sql += " WHERE is_active = 1"
    return db.rows_as_dicts(conn.execute(sql + " ORDER BY rule_id"))


def update_rule(conn: sqlite3.Connection, user: dict, rule_id: int, **changes) -> None:
    """Change a rule. A condition value that cannot be read is rejected before it is stored."""
    stored = dict(changes)
    if "targets" in stored and not isinstance(stored["targets"], str):
        stored["targets"] = json.dumps(stored["targets"])
    rule = {**dict(conn.execute("SELECT * FROM escalation_rule WHERE rule_id = ?", (rule_id,)).fetchone()), **stored}
    try:
        condition_met(rule, SAMPLE_INCIDENT, datetime.now())
        describe(rule)
    except (KeyError, TypeError, ValueError) as error:
        raise ValueError(f"The condition value does not fit this rule: {error}") from error
    assignments = ", ".join(f"{key} = ?" for key in stored)
    conn.execute(f"UPDATE escalation_rule SET {assignments} WHERE rule_id = ?", [*stored.values(), rule_id])
    conn.commit()
    db.audit(conn, user, "rule.updated", rule_id=rule_id, **changes)


def sla_hours(incident: dict, rule_value: str) -> int:
    return json.loads(rule_value)[incident["severity"]]


def condition_met(rule: dict, incident: dict, at: datetime) -> bool:
    field, op, raw = rule["field"], rule["op"], rule["value"]
    if field == "severity":
        return SEVERITY_RANK[incident["severity"]] >= SEVERITY_RANK[raw]
    if field == "loss_value":
        return (incident["loss_value"] or 0) >= float(raw)
    if field == "suspects":
        return bool(incident["suspects"])
    if field == "category":
        return incident["category"] in json.loads(raw)
    if field == "fir_status":
        return incident["fir_status"] == raw
    if field == SLA_FIELD:
        if incident["status"] == "Closed":
            return False
        reported = datetime.fromisoformat(incident["reported_at"])
        return at >= reported + timedelta(hours=sla_hours(incident, raw))
    return False


def describe(rule: dict) -> str:
    """The condition in plain words."""
    field, raw = rule["field"], rule["value"]
    if field == "severity":
        return f"severity is {raw} or higher"
    if field == "loss_value":
        return f"loss value is Rs {float(raw):,.0f} or more"
    if field == "suspects":
        return "an employee or other party is recorded as involved"
    if field == "category":
        return "category is " + " or ".join(json.loads(raw))
    if field == "fir_status":
        return f"FIR status is {raw}"
    if field == SLA_FIELD:
        hours = json.loads(raw)
        limits = ", ".join(f"{severity} {hours}h" for severity, hours in hours.items())
        return f"open longer than the time limit ({limits})"
    return f"{field} {rule['op']} {raw}"


def level_name(level: int) -> str:
    return LEVEL_NAMES.get(level, f"level {level}")


def _render(template: str, incident: dict, rule: dict) -> str:
    values = defaultdict(str)
    values.update(code=f"INC-{incident['incident_id']:04d}", title=incident["title"], severity=incident["severity"])
    if rule["field"] == SLA_FIELD:
        values["sla"] = str(sla_hours(incident, rule["value"]))
    return template.format_map(values)


def fire(conn: sqlite3.Connection, actor: dict, incident: dict, at: datetime | None = None) -> list[int]:
    """Check every active rule against one incident and raise the escalations that are due. Returns their ids."""
    at = at or datetime.now()
    created, highest = [], incident["escalation_level"]
    # The time-limit rule is checked last, so "one level up" means one above everything raised in this pass.
    for rule in sorted(rules(conn, active_only=True), key=lambda rule: rule["field"] == SLA_FIELD):
        already = conn.execute(
            "SELECT 1 FROM escalation WHERE incident_id = ? AND rule_id = ?", (incident["incident_id"], rule["rule_id"])
        ).fetchone()
        if already or not condition_met(rule, incident, at):
            continue
        level = highest + 1 if rule["field"] == SLA_FIELD else rule["level"]
        message = _render(rule["message"], incident, rule)
        cur = conn.execute(
            "INSERT INTO escalation (incident_id, rule_id, level, triggered_at, triggered_by, message)"
            " VALUES (?, ?, ?, ?, ?, ?)",
            (incident["incident_id"], rule["rule_id"], level, db.now(), actor["username"], message),
        )
        notified = []
        for role in json.loads(rule["targets"]):
            for user in conn.execute("SELECT username FROM app_user WHERE role = ? AND is_active = 1", (role,)):
                conn.execute(
                    "INSERT INTO notification (username, incident_id, message, created_at) VALUES (?, ?, ?, ?)",
                    (user["username"], incident["incident_id"], message, db.now()),
                )
                notified.append(user["username"])
        conn.commit()
        db.audit(conn, actor, "escalation.fired", incident["incident_id"], rule=rule["name"], level=level, notified=notified)
        created.append(cur.lastrowid)
        highest = max(highest, level)
    if highest != incident["escalation_level"]:
        conn.execute("UPDATE incident SET escalation_level = ?, updated_at = ? WHERE incident_id = ?",
                     (highest, db.now(), incident["incident_id"]))
        conn.commit()
    return created


def sla_sweep(conn: sqlite3.Connection, actor: dict, at: datetime | None = None) -> list[int]:
    """Re-check the time limit on every incident that is still open."""
    created = []
    for incident in db.incidents(conn):
        if incident["status"] != "Closed":
            created += fire(conn, actor, incident, at)
    return created


def list_all(conn: sqlite3.Connection) -> list[dict]:
    return db.rows_as_dicts(conn.execute(
        "SELECT e.*, i.title, i.severity, i.site, r.name AS rule_name, r.targets"
        " FROM escalation e JOIN incident i ON i.incident_id = e.incident_id"
        " LEFT JOIN escalation_rule r ON r.rule_id = e.rule_id"
        " ORDER BY e.escalation_id DESC"
    ))


def acknowledge(conn: sqlite3.Connection, user: dict, escalation_id: int) -> None:
    row = conn.execute("SELECT incident_id FROM escalation WHERE escalation_id = ?", (escalation_id,)).fetchone()
    conn.execute(
        "UPDATE escalation SET status = 'Acknowledged', acknowledged_by = ?, acknowledged_at = ? WHERE escalation_id = ?",
        (user["username"], db.now(), escalation_id),
    )
    conn.commit()
    db.audit(conn, user, "escalation.acknowledged", row["incident_id"], escalation_id=escalation_id)
