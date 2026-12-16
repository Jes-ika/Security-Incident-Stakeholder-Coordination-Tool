"""Checks on access control, legal tagging, escalation and the evidence chain. Run any time:  pytest"""
from __future__ import annotations

from datetime import datetime, timedelta
from pathlib import Path

import pytest

import auth
import db
import escalation
import evidence
import legal
import rbac

ADMIN = {"username": "admin", "role": "Admin"}
SECURITY = {"username": "security", "role": "Security"}
LEGAL = {"username": "legal", "role": "Legal"}
IT = {"username": "it", "role": "IT"}


@pytest.fixture
def conn(tmp_path, monkeypatch):
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "test.db")
    monkeypatch.setattr(db, "EVIDENCE_DIR", tmp_path / "evidence")
    connection = db.connect()
    db.init_db(connection)
    legal.load_map(connection)
    escalation.load_rules(connection)
    for username, role in (("admin", "Admin"), ("security", "Security"), ("hr", "HR"), ("legal", "Legal"),
                           ("finance", "Finance"), ("it", "IT"), ("ops", "Ops")):
        auth.create_user(connection, db.SYSTEM, username, username.title(), role, "pw")
    yield connection
    connection.close()


def make_incident(conn, **overrides):
    fields = dict(title="Test incident", category="Theft by outsider", severity="Medium", site="FC-N1",
                  occurred_at=db.now(), description="Something happened.", suspects=[], loss_value=5000)
    fields.update(overrides)
    incident_id = db.create_incident(conn, SECURITY, **fields)
    return db.get_incident(conn, incident_id)


# ------------------------------------------------------------------ passwords

def test_password_is_stored_hashed_and_verifies(conn):
    stored = conn.execute("SELECT password_hash FROM app_user WHERE username = 'ops'").fetchone()[0]
    assert "pw" not in stored and stored.startswith("pbkdf2_sha256$")
    assert auth.login(conn, "ops", "pw")["role"] == "Ops"
    assert auth.login(conn, "ops", "wrong") is None
    assert auth.login(conn, "nobody", "pw") is None


def test_deactivated_user_cannot_sign_in(conn):
    conn.execute("UPDATE app_user SET is_active = 0 WHERE username = 'ops'")
    conn.commit()
    assert auth.login(conn, "ops", "pw") is None


# ------------------------------------------------------------------ access control

def test_each_role_sees_only_what_its_job_needs(conn):
    incident = make_incident(conn, suspects=["EMP-1"], loss_value=99000, legal_tags=["BNS 303"], fir_status="Filed")
    hr = rbac.redact(incident, "HR")
    finance = rbac.redact(incident, "Finance")
    ops = rbac.redact(incident, "Ops")
    assert hr["suspects"] == ["EMP-1"] and "Restricted" in hr["loss_value"] and "Restricted" in hr["legal_tags"]
    assert finance["loss_value"] == 99000 and "Restricted" in finance["suspects"]
    assert "Restricted" in ops["loss_value"] and "Restricted" in ops["suspects"] and "Restricted" in ops["legal_tags"]
    # The original is never changed by redaction
    assert incident["loss_value"] == 99000 and ops["title"] == incident["title"]


def test_the_original_record_is_untouched_by_redaction(conn):
    incident = make_incident(conn, loss_value=1000)
    rbac.redact(incident, "Finance")
    assert db.get_incident(conn, incident["incident_id"])["loss_value"] == 1000


def test_only_security_and_admin_see_everything(conn):
    for role in rbac.ROLES:
        hidden = [field for field in rbac.FIELDS if not rbac.can(role, field)]
        assert bool(hidden) == (role not in ("Security", "Admin")), role


def test_edit_rights_follow_least_privilege(conn):
    assert rbac.allowed("HR", "edit_suspects") and not rbac.allowed("HR", "edit_loss")
    assert rbac.allowed("Finance", "edit_loss") and not rbac.allowed("Finance", "edit_suspects")
    assert rbac.allowed("Legal", "edit_legal") and not rbac.allowed("Security", "edit_legal")
    assert not rbac.allowed("Ops", "upload_evidence")


def test_update_refuses_columns_it_may_not_change(conn):
    incident = make_incident(conn)
    with pytest.raises(ValueError):
        db.update_incident(conn, ADMIN, incident["incident_id"], reported_by="someone_else")


# ------------------------------------------------------------------ legal tags

def test_tags_point_at_the_law_in_force_with_the_old_ipc_as_reference(conn):
    tags = legal.suggest(conn, "Theft by employee")
    sections = [tag["section"] for tag in tags]
    assert {"BNS 303", "BNS 306", "BNS 316(4)"} <= set(sections)
    assert all(tag["section"].startswith(("BNS", "IT Act", "DPDP")) for tag in legal.table(conn))
    assert all(tag["former_law"].startswith(("IPC", "n/a", "new law")) for tag in legal.table(conn))


def test_theft_by_an_employee_carries_a_stronger_charge_than_plain_theft(conn):
    by_category = {tag["section"] for tag in legal.suggest(conn, "Theft by outsider")}
    assert "BNS 306" in {tag["section"] for tag in legal.suggest(conn, "Theft by employee")}
    assert "BNS 306" not in by_category


def test_unmapped_category_has_no_suggestion(conn):
    assert legal.suggest(conn, "Other") == []


def test_every_configured_category_exists_in_the_map_or_is_other():
    from config import CATEGORIES
    assert set(CATEGORIES) - {tag[0] for tag in legal.LEGAL_MAP} == {"Other"}


def test_tags_are_suggestions_until_legal_confirms(conn):
    incident = make_incident(conn, category="Pilferage in transit", legal_tags=["BNS 316(3)"])
    assert incident["legal_confirmed_by"] is None
    db.update_incident(conn, LEGAL, incident["incident_id"], legal_tags=["BNS 316(3)"], legal_confirmed_by="legal",
                       legal_confirmed_at=db.now())
    assert db.get_incident(conn, incident["incident_id"])["legal_confirmed_by"] == "legal"


# ------------------------------------------------------------------ escalation

def rule_id(conn, name):
    return conn.execute("SELECT rule_id FROM escalation_rule WHERE name = ?", (name,)).fetchone()[0]


def escalations_for(conn, incident_id):
    return db.rows_as_dicts(conn.execute("SELECT * FROM escalation WHERE incident_id = ?", (incident_id,)))


def test_a_critical_incident_escalates_once(conn):
    incident = make_incident(conn, severity="Critical")
    assert len(escalation.fire(conn, db.SYSTEM, incident)) == 1
    assert escalation.fire(conn, db.SYSTEM, db.get_incident(conn, incident["incident_id"])) == []
    raised = escalations_for(conn, incident["incident_id"])
    assert len(raised) == 1 and raised[0]["rule_id"] == rule_id(conn, "Critical incident")
    assert db.get_incident(conn, incident["incident_id"])["escalation_level"] == 2


def test_large_loss_notifies_finance_and_security_not_ops(conn):
    incident = make_incident(conn, severity="High", loss_value=150000)
    escalation.fire(conn, db.SYSTEM, incident)
    notified = {row["username"] for row in db.rows_as_dicts(conn.execute(
        "SELECT username FROM notification WHERE incident_id = ?", (incident["incident_id"],)))}
    assert notified == {"security", "finance", "admin"}


def test_employee_involvement_notifies_hr(conn):
    escalation.fire(conn, db.SYSTEM, make_incident(conn, suspects=["EMP-9"]))
    assert [row["username"] for row in conn.execute(
        "SELECT username FROM notification WHERE incident_id = 1")] == ["hr"]


def test_filing_the_fir_notifies_legal(conn):
    incident = make_incident(conn)
    escalation.fire(conn, db.SYSTEM, incident)
    db.update_incident(conn, SECURITY, incident["incident_id"], fir_status="Filed")
    escalation.fire(conn, db.SYSTEM, db.get_incident(conn, incident["incident_id"]))
    assert [row["username"] for row in conn.execute("SELECT username FROM notification")] == ["legal", "admin"]


def test_time_limit_applies_only_after_the_limit_and_not_to_closed_incidents(conn):
    stamp = lambda hours_ago: (datetime.now() - timedelta(hours=hours_ago)).strftime("%Y-%m-%d %H:%M:%S")  # noqa: E731
    overdue = make_incident(conn, severity="Critical", reported_at=stamp(1))
    fresh = make_incident(conn, severity="Critical")
    closed = make_incident(conn, severity="Medium", status="Closed", reported_at=stamp(48))
    for incident in (overdue, fresh, closed):
        escalation.fire(conn, db.SYSTEM, db.get_incident(conn, incident["incident_id"]))  # as at creation
    escalation.sla_sweep(conn, db.SYSTEM, at=datetime.now() + timedelta(hours=3))  # three hours later
    assert len(escalations_for(conn, overdue["incident_id"])) == 2  # critical, then the time limit (4h for Critical)
    assert len(escalations_for(conn, fresh["incident_id"])) == 1  # critical only; 3h old is inside the limit
    assert escalations_for(conn, closed["incident_id"]) == []  # closed incidents are never overdue
    assert db.get_incident(conn, overdue["incident_id"])["escalation_level"] == 3  # one level up from 2


def test_an_inactive_rule_does_not_fire(conn):
    escalation.update_rule(conn, ADMIN, rule_id(conn, "Critical incident"), is_active=0)
    assert escalation.fire(conn, db.SYSTEM, make_incident(conn, severity="Critical")) == []


def test_a_rule_with_an_unreadable_value_is_rejected(conn):
    with pytest.raises(ValueError):
        escalation.update_rule(conn, ADMIN, rule_id(conn, "Large loss"), value="one lakh")


def test_time_limit_raises_one_level_above_where_the_incident_already_is(conn):
    reported = (datetime.now() - timedelta(hours=5)).strftime("%Y-%m-%d %H:%M:%S")
    overdue = make_incident(conn, severity="Critical", reported_at=reported)
    escalation.fire(conn, db.SYSTEM, overdue)  # the Critical rule and the time limit fire in the same pass
    sla = [row for row in escalations_for(conn, overdue["incident_id"]) if row["rule_id"] == rule_id(conn, "SLA breached")]
    assert sla[0]["level"] == 3  # one above the level the Critical rule set, not one above where it started


def test_acknowledging_records_who_did_it(conn):
    incident = make_incident(conn, severity="Critical")
    (escalation_id,) = escalation.fire(conn, db.SYSTEM, incident)
    escalation.acknowledge(conn, SECURITY, escalation_id)
    row = conn.execute("SELECT status, acknowledged_by FROM escalation").fetchone()
    assert tuple(row) == ("Acknowledged", "security")


# ------------------------------------------------------------------ evidence

def sample_file() -> bytes:
    return b"time,event\n02:11,process_start\n02:14,network\n"


def log_evidence(conn) -> int:
    """A log file attached to a real incident (evidence must belong to one)."""
    if db.get_incident(conn, 1) is None:
        make_incident(conn)
    return evidence.add_evidence(conn, IT, 1, "Log export", "Terminal log", "Terminal T-14", filename="log.txt",
                                 content=sample_file())


def test_chain_is_intact_when_nothing_was_touched(conn):
    item = log_evidence(conn)
    evidence.add_custody_event(conn, IT, item, "Transferred", "it", "security", "Security office", "Investigation")
    evidence.add_custody_event(conn, SECURITY, item, "Verified", "security", "security", "Evidence room", "Re-check")
    result = evidence.verify(conn, item)
    # "Collected" is written when the evidence is recorded, plus the two events added above
    assert (result["file_status"], result["chain_status"], result["events"], result["overall"]) == ("Intact", "Intact", 3, "Intact")


def test_changed_file_is_detected(conn):
    item = log_evidence(conn)
    path = conn.execute("SELECT stored_path FROM evidence WHERE evidence_id = ?", (item,)).fetchone()[0]
    Path(path).write_bytes(b"time,event\n02:11,process_start\n02:14,network\n03:00,deleted\n")
    result = evidence.verify(conn, item)
    assert result["file_status"] == "File changed since collection" and result["overall"] == "Check needed"


def test_edited_custody_event_breaks_the_chain(conn):
    item = log_evidence(conn)
    evidence.add_custody_event(conn, IT, item, "Transferred", "it", "security", "Security office", "Investigation")
    evidence.add_custody_event(conn, SECURITY, item, "Verified", "security", "security", "Evidence room", "Re-check")
    conn.execute("UPDATE custody_event SET purpose = 'nothing to see' WHERE seq = 1")  # a quiet edit of step 1
    conn.commit()
    result = evidence.verify(conn, item)
    assert result["chain_status"] == "Broken at event 1" and result["file_status"] == "Intact"


def test_deleted_custody_event_breaks_the_chain(conn):
    item = log_evidence(conn)
    for step in range(3):
        evidence.add_custody_event(conn, SECURITY, item, "Accessed", "security", "security", "Evidence room", f"Step {step}")
    assert evidence.verify(conn, item)["events"] == 4  # Collected, then three accesses
    conn.execute("DELETE FROM custody_event WHERE seq = 2")
    conn.commit()
    # The chain is checked link by link, so the break shows at the first event after the gap
    assert evidence.verify(conn, item)["chain_status"] == "Broken at event 3"


def test_physical_item_without_a_file_is_anchored_to_its_seal(conn):
    make_incident(conn)
    item = evidence.add_evidence(conn, SECURITY, 1, "Physical item", "Sealed parcel", "Returns hub", "Box with stone", seal_number="SEAL-1")
    evidence.add_custody_event(conn, SECURITY, item, "Sealed", "returns desk", "security", "Evidence room", "For handover")
    result = evidence.verify(conn, item)
    assert result["file_status"].startswith("No file") and result["overall"] == "Intact"


def test_incident_pack_names_every_hash(conn):
    log_evidence(conn)
    pack = evidence.export_incident_pack(conn, 1)
    assert conn.execute("SELECT sha256 FROM evidence").fetchone()[0] in pack
    assert conn.execute("SELECT event_hash FROM custody_event").fetchone()[0] in pack


def test_audit_chain_breaks_when_an_entry_is_rewritten(conn):
    make_incident(conn)
    assert db.verify_audit_log(conn) == []
    conn.execute("UPDATE audit_log SET details = '{}' WHERE log_id = 1")
    conn.commit()
    assert db.verify_audit_log(conn) == [1]
