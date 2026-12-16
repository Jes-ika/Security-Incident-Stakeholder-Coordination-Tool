"""Role-based access control: who can see what, and who can change it.

Seven roles. For each group of fields a role holds one of three permissions:

  full  see it and change it
  read  see it
  none  hidden; the app shows "Restricted" in its place

The rule of least privilege: a role sees only what its job needs. HR needs the
employees involved, not the loss figures. Finance needs the money, not the
people. Legal needs the sections and the FIR, not the employees.
"""
from __future__ import annotations

ROLES = ["Admin", "Security", "HR", "Legal", "Finance", "IT", "Ops"]

FIELDS = {
    "basics": "Title, category, severity, site, time and description",
    "status": "Status and assignment",
    "suspects": "Employees and parties involved",
    "loss": "Loss and recovery value",
    "legal_tags": "Legal tags (BNS sections)",
    "fir": "FIR details",
    "evidence": "Evidence and custody log",
    "notes": "Investigation notes",
}

FULL, READ, NONE = "full", "read", "none"

PERMISSIONS = {
    #             basics  status  suspects  loss   legal_tags  fir    evidence  notes
    "Admin":    dict(basics=FULL, status=FULL, suspects=FULL, loss=FULL, legal_tags=FULL, fir=FULL, evidence=FULL, notes=FULL),
    "Security": dict(basics=FULL, status=FULL, suspects=FULL, loss=FULL, legal_tags=FULL, fir=FULL, evidence=FULL, notes=FULL),
    "HR":       dict(basics=READ, status=READ, suspects=FULL, loss=NONE, legal_tags=NONE, fir=NONE, evidence=READ, notes=NONE),
    "Legal":    dict(basics=READ, status=READ, suspects=NONE, loss=READ, legal_tags=FULL, fir=FULL, evidence=READ, notes=FULL),
    "Finance":  dict(basics=READ, status=NONE, suspects=NONE, loss=FULL, legal_tags=NONE, fir=NONE, evidence=NONE, notes=NONE),
    "IT":       dict(basics=READ, status=READ, suspects=NONE, loss=NONE, legal_tags=NONE, fir=NONE, evidence=READ, notes=NONE),
    "Ops":      dict(basics=READ, status=FULL, suspects=NONE, loss=NONE, legal_tags=NONE, fir=NONE, evidence=NONE, notes=NONE),
}

# Which actions each role may take.
ACTIONS = {
    "create_incident": ROLES,
    "change_status": ["Admin", "Security", "Ops"],
    "assign": ["Admin", "Security"],
    "edit_loss": ["Admin", "Security", "Finance"],
    "edit_legal": ["Admin", "Legal"],
    "edit_fir": ["Admin", "Security", "Legal"],
    "edit_suspects": ["Admin", "Security", "HR"],
    "add_note": ["Admin", "Security", "Legal"],
    "upload_evidence": ["Admin", "Security", "Legal", "IT"],
    "add_custody_event": ["Admin", "Security", "Legal", "IT"],
    "export_incident": ["Admin", "Security", "Legal"],
    "acknowledge_escalation": ROLES,
    "manage_users": ["Admin"],
    "manage_rules": ["Admin"],
    "view_audit_log": ["Admin", "Security"],
}

# Incident columns and the field group each belongs to.
FIELD_OF = {
    "title": "basics", "category": "basics", "severity": "basics", "site": "basics",
    "occurred_at": "basics", "reported_at": "basics", "reported_by": "basics", "description": "basics",
    "status": "status", "assigned_to": "status",
    "suspects": "suspects",
    "loss_value": "loss", "recovery_value": "loss",
    "legal_tags": "legal_tags", "legal_confirmed_by": "legal_tags", "legal_confirmed_at": "legal_tags",
    "fir_number": "fir", "police_station": "fir", "fir_status": "fir",
}


def permission(role: str, field: str) -> str:
    return PERMISSIONS.get(role, {}).get(field, NONE)


def can(role: str, field: str) -> bool:
    """True when the role may see the field."""
    return permission(role, field) in (FULL, READ)


def allowed(role: str, action: str) -> bool:
    return role in ACTIONS.get(action, [])


def who_can(field: str) -> str:
    names = [role for role in ROLES if can(role, field)]
    return " and ".join([", ".join(names[:-1]), names[-1]]) if len(names) > 1 else (names[0] if names else "nobody")


def restricted_label(field: str) -> str:
    return f"Restricted: {FIELDS[field]}; visible to {who_can(field)}."


def redact(incident: dict, role: str) -> dict:
    """A copy of the incident with every field the role may not see replaced by a notice."""
    hidden = dict(incident)
    for column, field in FIELD_OF.items():
        if column in hidden and not can(role, field):
            hidden[column] = restricted_label(field)
    return hidden


def matrix() -> list[dict]:
    return [{"Role": role, **{field: PERMISSIONS[role][field] for field in FIELDS}} for role in ROLES]
