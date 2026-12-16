"""Security Incident & Stakeholder Coordination Tool: the Streamlit front-end.

Run once:   python seed.py
Then:       streamlit run app.py
"""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime

import pandas as pd
import plotly.express as px
import streamlit as st

import auth
import db
import escalation
import evidence
import legal
import rbac
from config import CATEGORIES, CUSTODY_ACTIONS, EVIDENCE_TYPES, FIR_STATUSES, SEVERITIES, SITES, STATUSES

st.set_page_config(page_title="Incident Coordination", page_icon="🛡️", layout="wide")
st.markdown("<style>.block-container {padding-top: 1.4rem;}</style>", unsafe_allow_html=True)

COLOURS = {"Low": "#4caf50", "Medium": "#ffc107", "High": "#ff9800", "Critical": "#d62728"}
LIST_COLUMNS = ["incident_id", "title", "severity", "status", "site", "occurred_at", "assigned_to", "loss_value",
                "suspects", "legal_tags"]
CUSTODY_VIEW = {"seq": "Step", "occurred_at": "When", "actor": "By", "action": "Action", "from_party": "From",
                "to_party": "To", "location": "Where", "purpose": "Why", "event_hash": "Event hash"}


def code(incident_id: int) -> str:
    return f"INC-{incident_id:04d}"


def tiles(items, columns=None):
    cols = st.columns(columns or len(items))
    for col, (label, value) in zip(cols, items):
        col.metric(label, value)


def show_table(rows, columns=None) -> None:
    frame = rows if isinstance(rows, pd.DataFrame) else pd.DataFrame(rows)
    if columns:
        frame = frame[[column for column in columns if column in frame]]
    st.dataframe(frame, hide_index=True, width="stretch")


def parse_time(text: str) -> str | None:
    try:
        return datetime.fromisoformat(text.strip()).strftime("%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None


def incidents_frame(conn, role: str) -> pd.DataFrame:
    """Every incident as the role may see it: fields it cannot see are replaced by a notice."""
    rows = []
    for incident in db.incidents(conn):
        visible = rbac.redact(incident, role)
        row = {key: visible[key] for key in LIST_COLUMNS}
        for key in ("suspects", "legal_tags"):
            if isinstance(row[key], list):
                row[key] = ", ".join(row[key]) or "none"
        rows.append(row)
    return pd.DataFrame(rows, columns=LIST_COLUMNS).rename(columns={
        "incident_id": "Incident", "title": "Title", "severity": "Severity", "status": "Status", "site": "Site",
        "occurred_at": "Occurred", "assigned_to": "Assigned", "loss_value": "Loss (₹)",
        "suspects": "People involved", "legal_tags": "Legal tags",
    })


@st.cache_resource(show_spinner=False)
def get_conn():
    conn = db.connect()
    db.init_db(conn)
    return conn


def login_form(conn) -> None:
    st.title("Security Incident Coordination")
    left, middle, right = st.columns([1, 2, 1])
    with middle:
        with st.form("login"):
            username = st.text_input("Username")
            password = st.text_input("Password", type="password")
            if st.form_submit_button("Sign in", width="stretch"):
                user = auth.login(conn, username, password)
                if user is None:
                    st.error("Wrong username or password, or the account is deactivated.")
                else:
                    db.audit(conn, user, "auth.login")
                    st.session_state["user"] = user
                    st.rerun()
        st.caption("Seven demo accounts, one per role. The list is in the README.")


# ------------------------------------------------------------------ dashboard and incidents

def page_dashboard(conn, user: dict) -> None:
    role = user["role"]
    st.subheader("Dashboard")
    incidents = db.incidents(conn)
    open_rows = [incident for incident in incidents if incident["status"] != "Closed"]
    pending = sum(1 for row in escalation.list_all(conn) if row["status"] == "Pending")
    items = [("Open incidents", len(open_rows)), ("Critical and open", sum(i["severity"] == "Critical" for i in open_rows))]
    if rbac.can(role, "loss"):
        items.append(("Loss on open incidents", f"₹{sum(i['loss_value'] or 0 for i in open_rows):,.0f}"))
    items.append(("Escalations awaiting acknowledgement", pending))
    tiles(items)

    frame = incidents_frame(conn, role)
    left, right = st.columns(2)
    by_category = pd.Series([incident["category"] for incident in incidents]).value_counts()
    fig = px.bar(x=by_category.to_numpy(), y=by_category.index, orientation="h", color_discrete_sequence=["#607d8b"],
                 title="Incidents by category")
    fig.update_layout(margin=dict(l=10, r=10, t=50, b=10), height=340, xaxis_title="Incidents", yaxis_title=None)
    left.plotly_chart(fig, width="stretch")

    by_severity = pd.Series([incident["severity"] for incident in incidents]).value_counts().reindex(SEVERITIES, fill_value=0)
    fig = px.bar(x=SEVERITIES, y=by_severity.to_numpy(), color=SEVERITIES, color_discrete_map=COLOURS,
                 title="Incidents by severity")
    fig.update_layout(margin=dict(l=10, r=10, t=50, b=10), height=340, showlegend=False, xaxis_title=None,
                      yaxis_title="Incidents")
    right.plotly_chart(fig, width="stretch")

    st.markdown("**All incidents.** Fields your role cannot see are marked Restricted.")
    show_table(frame)


def page_incidents(conn, user: dict) -> None:
    st.subheader("Incidents")
    frame = incidents_frame(conn, user["role"])
    c1, c2, c3 = st.columns(3)
    status = c1.selectbox("Status", ["All"] + STATUSES)
    severity = c2.selectbox("Severity", ["All"] + SEVERITIES)
    site = c3.selectbox("Site", ["All"] + SITES)
    shown = frame
    for column, value in (("Status", status), ("Severity", severity), ("Site", site)):
        if value != "All":
            shown = shown[shown[column] == value]
    show_table(shown)

    if frame.empty:
        return
    options = [f"{code(int(incident_id))} · {title}" for incident_id, title in zip(frame["Incident"], frame["Title"])]
    chosen = st.selectbox("Open an incident", options)
    incident_detail(conn, user, frame["Incident"].iloc[options.index(chosen)])


def incident_detail(conn, user: dict, incident_id: int) -> None:
    role = user["role"]
    inc = db.get_incident(conn, int(incident_id))

    def save(**changes) -> None:
        db.update_incident(conn, user, int(incident_id), **changes)
        escalation.fire(conn, db.SYSTEM, db.get_incident(conn, int(incident_id)))
        st.rerun()

    st.divider()
    st.markdown(f"### {code(int(incident_id))} · {inc['title']}")
    st.caption(f"{inc['severity']} · {inc['status']} · {inc['site']} · occurred {inc['occurred_at']} · "
               f"reported {inc['reported_at']} by {inc['reported_by']} · "
               f"raised to: {escalation.level_name(inc['escalation_level'])}")

    left, right = st.columns([3, 2])
    with left:
        st.write(inc["description"])

        if rbac.can(role, "status"):
            st.markdown(f"**Status:** {inc['status']} · **Assigned to:** {inc['assigned_to'] or 'unassigned'}")
            can_status, can_assign = rbac.allowed(role, "change_status"), rbac.allowed(role, "assign")
            if can_status or can_assign:
                assignees = ["(unassigned)"] + [member["username"] for member in db.users(conn)]
                current = inc["assigned_to"] if inc["assigned_to"] in assignees else "(unassigned)"
                with st.form(f"status_{incident_id}"):
                    new_status = st.selectbox("Status", STATUSES, index=STATUSES.index(inc["status"]), disabled=not can_status)
                    new_assignee = st.selectbox("Assigned to", assignees, index=assignees.index(current), disabled=not can_assign)
                    if st.form_submit_button("Save status and assignment"):
                        changes = {}
                        if can_status and new_status != inc["status"]:
                            changes["status"] = new_status
                        if can_assign and new_assignee != current:
                            changes["assigned_to"] = None if new_assignee == "(unassigned)" else new_assignee
                        save(**changes)
        else:
            st.info(rbac.restricted_label("status"))

        if rbac.can(role, "suspects"):
            st.markdown("**Employees and parties involved**")
            st.write(", ".join(inc["suspects"]) if inc["suspects"] else "None recorded.")
            if rbac.allowed(role, "edit_suspects"):
                with st.form(f"suspects_{incident_id}"):
                    text = st.text_area("One per line", value="\n".join(inc["suspects"]))
                    if st.form_submit_button("Save the people involved"):
                        save(suspects=[line.strip() for line in text.splitlines() if line.strip()])
        else:
            st.info(rbac.restricted_label("suspects"))

        if rbac.can(role, "notes"):
            st.markdown("**Investigation notes**")
            notes = db.notes(conn, int(incident_id))
            for note in notes:
                st.markdown(f"- *{note['created_at']} · {note['author']} ({note['role']})*: {note['text']}")
            if rbac.allowed(role, "add_note"):
                with st.form(f"note_{incident_id}"):
                    note = st.text_area("Add a note")
                    if st.form_submit_button("Add note"):
                        if note.strip():
                            db.add_note(conn, user, int(incident_id), note)
                            st.rerun()
        else:
            st.info(rbac.restricted_label("notes"))

    with right:
        if rbac.can(role, "loss"):
            c1, c2 = st.columns(2)
            c1.metric("Loss value", f"₹{(inc['loss_value'] or 0):,.0f}")
            c2.metric("Recovered", f"₹{inc['recovery_value'] or 0:,.0f}")
            if rbac.allowed(role, "edit_loss"):
                with st.form(f"loss_{incident_id}"):
                    loss_value = st.number_input("Loss value (₹)", min_value=0, step=500, value=int(inc["loss_value"] or 0))
                    recovery_value = st.number_input("Recovered (₹)", min_value=0, step=500, value=int(inc["recovery_value"] or 0))
                    if st.form_submit_button("Save amounts"):
                        save(loss_value=loss_value or None, recovery_value=recovery_value)
        else:
            st.info(rbac.restricted_label("loss"))

        if rbac.can(role, "legal_tags"):
            confirmed = inc["legal_confirmed_by"]
            st.markdown("**Legal tags**" + (f" (confirmed by {confirmed})" if confirmed
                                            else " (suggested from the category; not yet confirmed by Legal)"))
            suggestions = legal.suggest(conn, inc["category"])
            meanings = legal.titles(conn)
            if suggestions:
                show_table([{"Section": s["section"], "Offence": s["offence"], "Replaced": s["former_law"],
                             "Applies": s["applies_when"]} for s in suggestions])
            else:
                st.caption("No standard section is mapped to this category. Legal adds tags by hand.")
            st.write("Tagged: " + (", ".join(f"{tag} ({meanings.get(tag, '')})" for tag in inc["legal_tags"]) or "none"))
            if rbac.allowed(role, "edit_legal"):
                options = list(dict.fromkeys([s["section"] for s in suggestions] + inc["legal_tags"]))
                with st.form(f"legal_{incident_id}"):
                    picked = st.multiselect("Sections to tag", options, default=inc["legal_tags"])
                    stamp = st.checkbox("Confirm the tags as correct", value=bool(confirmed))
                    if st.form_submit_button("Save legal tags"):
                        save(legal_tags=picked, legal_confirmed_by=user["username"] if stamp else None,
                             legal_confirmed_at=db.now() if stamp else None)
            st.caption("Suggestions only. Which sections apply is for Legal and the police to decide.")
        else:
            st.info(rbac.restricted_label("legal_tags"))

        if rbac.can(role, "fir"):
            detail = f"{inc['fir_number']} · {inc['police_station']}" if inc["fir_number"] else "no number recorded"
            st.markdown(f"**FIR:** {inc['fir_status']} ({detail})")
            if rbac.allowed(role, "edit_fir"):
                with st.form(f"fir_{incident_id}"):
                    fir_status = st.selectbox("FIR status", FIR_STATUSES, index=FIR_STATUSES.index(inc["fir_status"]))
                    fir_number = st.text_input("FIR number", value=inc["fir_number"] or "")
                    police_station = st.text_input("Police station", value=inc["police_station"] or "")
                    if st.form_submit_button("Save FIR details"):
                        save(fir_status=fir_status, fir_number=fir_number or None, police_station=police_station or None)
        else:
            st.info(rbac.restricted_label("fir"))

    st.divider()
    evidence_section(conn, user, int(incident_id))


def evidence_section(conn, user: dict, incident_id: int) -> None:
    role = user["role"]
    st.markdown("#### Evidence")
    if not rbac.can(role, "evidence"):
        st.info(rbac.restricted_label("evidence"))
        return
    items = evidence.items(conn, incident_id)
    if not items:
        st.caption("No evidence recorded yet.")
    else:
        show_table([{"#": item["evidence_id"], "Type": item["evidence_type"], "Label": item["label"],
                     "Seal": item["seal_number"] or "", "Collected by": item["collected_by"],
                     "Collected at": item["collected_at"], "SHA-256": item["sha256"][:16] + "…"} for item in items])
        options = [f"#{item['evidence_id']} {item['label']}" for item in items]
        chosen = st.selectbox("Open an evidence item", options)
        item_id = items[options.index(chosen)]["evidence_id"]

        tab_log, tab_check, tab_add, tab_new = st.tabs(["Custody log", "Integrity check", "Add custody event", "Add evidence"])
        with tab_log:
            events = evidence.custody_events(conn, item_id)
            if events:
                frame = pd.DataFrame(events)
                st.dataframe(frame[[c for c in CUSTODY_VIEW if c in frame]].rename(columns=CUSTODY_VIEW), hide_index=True, width="stretch")
            if rbac.allowed(role, "export_incident"):
                c1, c2 = st.columns(2)
                c1.download_button("Download custody log (CSV)", evidence.to_csv_bytes(evidence.custody_log(conn, incident_id)),
                                   f"{code(incident_id)}_custody_log.csv", "text/csv", width="stretch")
                c2.download_button("Download incident pack (Markdown)",
                                   evidence.export_incident_pack(conn, incident_id).encode("utf-8"),
                                   f"{code(incident_id)}_pack.md", "text/markdown", width="stretch")
        with tab_check:
            st.caption("Re-hashes the file and recomputes the whole chain from the evidence's own hash.")
            if st.button("Run the check", key=f"verify_{item_id}"):
                result = evidence.verify(conn, item_id)
                if result["overall"] == "Intact":
                    st.success(f"Intact. File: {result['file_status']}. Chain: {result['chain_status']} ({result['events']} events).")
                else:
                    st.error(f"Check needed. File: {result['file_status']}. Chain: {result['chain_status']}.")
            st.caption("A hash shows the bytes are unchanged. It is not proof of where they came from and not a certificate "
                       "for court; that certificate is prepared by Legal.")
        with tab_add:
            if not rbac.allowed(role, "add_custody_event"):
                st.info("Your role cannot add custody events.")
            else:
                with st.form(f"custody_{item_id}"):
                    action = st.selectbox("Action", CUSTODY_ACTIONS, index=1)
                    from_party = st.text_input("From")
                    to_party = st.text_input("To")
                    location = st.text_input("Where")
                    purpose = st.text_input("Why")
                    if st.form_submit_button("Add event"):
                        evidence.add_custody_event(conn, user, item_id, action, from_party, to_party, location, purpose)
                        st.rerun()
        with tab_new:
            if not rbac.allowed(role, "upload_evidence"):
                st.info("Your role cannot add evidence.")
                return
            keys = [f"etype_{incident_id}", f"elabel_{incident_id}", f"esrc_{incident_id}", f"edesc_{incident_id}",
                    f"eseal_{incident_id}"]
            evidence_type = st.selectbox("Type", EVIDENCE_TYPES, key=keys[0])
            label = st.text_input("Label", key=keys[1])
            source_location = st.text_input("Collected from", key=keys[2])
            description = st.text_area("Description", key=keys[3])
            seal_number = st.text_input("Seal number (physical items)", key=keys[4])
            uploaded = st.file_uploader("File (optional; a physical item can be recorded without one)", key=f"efile_{incident_id}")
            add_label = "Record with the attached file" if uploaded is not None else "Record without a file"
            if st.button(add_label, key=f"eadd_{incident_id}", width="stretch"):
                if not label.strip():
                    st.error("Give the evidence a label.")
                else:
                    evidence.add_evidence(conn, user, incident_id, evidence_type, label.strip(), source_location.strip(),
                                         description.strip(), seal_number.strip() or None,
                                         uploaded.name if uploaded is not None else None,
                                         uploaded.getbuffer() if uploaded is not None else None)
                    for key in keys:
                        st.session_state.pop(key, None)
                    st.rerun()


# ------------------------------------------------------------------ reporting, escalations, notifications

def page_report(conn, user: dict) -> None:
    st.subheader("Report an incident")
    st.caption("Anyone can report. Who then sees the details is decided by role (Admin → Permissions).")
    with st.form("report"):
        title = st.text_input("Title")
        c1, c2, c3 = st.columns(3)
        category = c1.selectbox("Category", CATEGORIES)
        severity = c2.selectbox("Severity", SEVERITIES, index=1)
        site = c3.selectbox("Site", SITES)
        when = st.text_input("Occurred at (YYYY-MM-DD HH:MM)", datetime.now().strftime("%Y-%m-%d %H:%M"))
        description = st.text_area("What happened")
        suspects = st.text_area("Employees or parties involved, one per line (Security, HR and Admin will see this)")
        loss_value = st.number_input("Loss value in rupees (0 if not known)", min_value=0, step=500, value=0)
        submitted = st.form_submit_button("Create the incident")
    if submitted:
        if not title.strip() or not description.strip():
            st.error("A title and a description are required.")
            return
        occurred_at = parse_time(when)
        if occurred_at is None:
            st.warning("The time could not be read, so the report time was used instead.")
            occurred_at = db.now()
        tags = [tag["section"] for tag in legal.suggest(conn, category)]
        incident_id = db.create_incident(
            conn, user, title=title.strip(), category=category, severity=severity, site=site, occurred_at=occurred_at,
            description=description.strip(),
            suspects=[line.strip() for line in suspects.splitlines() if line.strip()],
            loss_value=loss_value or None, legal_tags=tags,
        )
        db.audit(conn, user, "incident.created", incident_id)
        raised = escalation.fire(conn, db.SYSTEM, db.get_incident(conn, incident_id))
        st.success(f"{code(incident_id)} is recorded. Legal tags suggested: {', '.join(tags) or 'none for this category'}. "
                   f"Escalations raised: {len(raised)}. Open it under Incidents.")


def page_escalations(conn, user: dict) -> None:
    st.subheader("Escalations")
    which = st.radio("Show", ["Pending", "All"], horizontal=True)
    shown = [row for row in escalation.list_all(conn) if which == "All" or row["status"] == "Pending"]
    table = [{
        "Escalation": row["escalation_id"], "Incident": code(row["incident_id"]), "Title": row["title"],
        "Severity": row["severity"], "Rule": row["rule_name"], "Raised to": escalation.level_name(row["level"]),
        "Raised at": row["triggered_at"],
        "Notified": ", ".join(json.loads(row["targets"])) if row["targets"] else "",
        "Status": row["status"], "Acknowledged by": row["acknowledged_by"] or "",
    } for row in shown]
    show_table(table, ["Escalation", "Incident", "Title", "Severity", "Rule", "Raised to", "Raised at", "Notified", "Status", "Acknowledged by"])

    pending = [row for row in shown if row["status"] == "Pending"]
    if pending:
        st.markdown("**Acknowledge**")
        for row in pending:
            c1, c2 = st.columns([5, 1])
            c1.write(f"{code(row['incident_id'])} {row['title']} · {row['rule_name']} · raised to "
                     f"{escalation.level_name(row['level'])}")
            if c2.button("Acknowledge", key=f"ack_{row['escalation_id']}", width="stretch"):
                escalation.acknowledge(conn, user, row["escalation_id"])
                st.rerun()

    st.markdown("**Rules.** " + ("Edit them under Admin." if user["role"] != "Admin" else "Edit them under Admin → Escalation rules."))
    show_table([{
        "Rule": rule["name"], "Fires when": escalation.describe(rule),
        "Notifies": ", ".join(json.loads(rule["targets"])),
        "Raises to": "one level above the current one" if rule["field"] == escalation.SLA_FIELD
        else escalation.level_name(rule["level"]),
        "Active": "yes" if rule["is_active"] else "no",
    } for rule in escalation.rules(conn)])


def page_notifications(conn, user: dict) -> None:
    st.subheader("Notifications")
    rows = db.notifications(conn, user["username"])
    if not rows:
        st.info("Nothing yet.")
        return
    if st.button("Mark all as read", width="stretch"):
        db.mark_notifications_read(conn, user["username"])
        st.rerun()
    for row in rows:
        st.markdown(("🔴 " if not row["is_read"] else "○ ") + f"{row['created_at']} · {row['message']}")


def page_evidence_vault(conn, user: dict) -> None:
    st.subheader("Evidence vault")
    st.caption("Every piece of evidence across incidents, for the roles that may see evidence.")
    items = evidence.items(conn)
    if not items:
        st.info("No evidence recorded yet.")
        return
    if st.button("Verify everything now"):
        st.session_state["verify_all"] = {item["evidence_id"]: evidence.verify(conn, item["evidence_id"]) for item in items}
    results = st.session_state.get("verify_all", {})
    show_table([{
        "#": item["evidence_id"], "Incident": code(item["incident_id"]), "Type": item["evidence_type"],
        "Label": item["label"], "Collected by": item["collected_by"], "Collected at": item["collected_at"],
        "File": results.get(item["evidence_id"], {}).get("file_status", "not checked"),
        "Custody chain": results.get(item["evidence_id"], {}).get("chain_status", "not checked"),
        "Events": results.get(item["evidence_id"], {}).get("events", ""),
    } for item in items])
    if any(result["overall"] != "Intact" for result in results.values()):
        st.error("At least one item needs a check. Open it under Incidents → Evidence → Integrity check.")
    if rbac.allowed(user["role"], "export_incident"):
        st.download_button("Download every custody event (CSV)", evidence.to_csv_bytes(evidence.custody_log(conn)),
                           "custody_log.csv", "text/csv", width="stretch")


# ------------------------------------------------------------------ admin and audit

def audit_panel(conn) -> None:
    broken = db.verify_audit_log(conn)
    if broken:
        st.error(f"The audit chain is broken at entries {broken}.")
    else:
        st.success("The audit chain is intact: every entry still hashes to the next.")
    show_table([{key: row[key] for key in ("log_id", "occurred_at", "username", "role", "action", "incident_id", "details")}
                for row in db.audit_log(conn)])
    st.download_button("Download audit log (CSV)", pd.DataFrame(db.audit_log(conn, limit=1_000_000)).to_csv(index=False).encode("utf-8"),
                       "audit_log.csv", "text/csv", width="stretch")


def page_admin(conn, user: dict) -> None:
    st.subheader("Admin")
    tab_users, tab_rules, tab_access, tab_audit = st.tabs(["Users", "Escalation rules", "Permissions", "Audit log"])

    with tab_users:
        members = db.users(conn, include_inactive=True)
        show_table([{"Username": m["username"], "Name": m["full_name"], "Role": m["role"],
                     "Active": "yes" if m["is_active"] else "no", "Created": m["created_at"]} for m in members])
        with st.form("add_user"):
            st.markdown("**Add a user**")
            c1, c2 = st.columns(2)
            new_username = c1.text_input("Username")
            new_name = c2.text_input("Full name")
            new_role = c1.selectbox("Role", rbac.ROLES)
            new_password = c2.text_input("Temporary password", type="password")
            if st.form_submit_button("Create user"):
                if not (new_username.strip() and new_name.strip() and new_password):
                    st.error("Username, full name and password are required.")
                else:
                    try:
                        auth.create_user(conn, user, new_username, new_name, new_role, new_password)
                        st.rerun()
                    except sqlite3.IntegrityError:
                        st.error("That username already exists.")
        st.markdown("**Deactivate or reactivate**")
        for member in members:
            if member["username"] == user["username"]:
                continue
            c1, c2 = st.columns([4, 1])
            c1.write(f"{member['username']} · {member['full_name']} · {member['role']}")
            if c2.button("Deactivate" if member["is_active"] else "Reactivate", key=f"toggle_{member['user_id']}", width="stretch"):
                is_active = 0 if member["is_active"] else 1
                conn.execute("UPDATE app_user SET is_active = ? WHERE user_id = ?", (is_active, member["user_id"]))
                conn.commit()
                db.audit(conn, user, "user.set_active", username=member["username"], is_active=is_active)
                st.rerun()

    with tab_rules:
        st.caption("Condition value formats: a severity name, a rupee amount, a JSON list of categories, an FIR status, "
                   "or a JSON object of hours by severity.")
        for rule in escalation.rules(conn):
            with st.expander(f"{rule['name']}: notifies {', '.join(json.loads(rule['targets']))}"
                             + ("" if rule["is_active"] else " (inactive)")):
                st.write("Fires when " + escalation.describe(rule) + ".")
                with st.form(f"rule_{rule['rule_id']}"):
                    active = st.toggle("Active", value=bool(rule["is_active"]))
                    value = st.text_input("Condition value", value=rule["value"])
                    level = st.number_input("Raises the incident to level", 0, 4, rule["level"])
                    targets = st.multiselect("Roles to notify", rbac.ROLES, default=json.loads(rule["targets"]))
                    message = st.text_area("Message", value=rule["message"])
                    if st.form_submit_button("Save rule"):
                        try:
                            escalation.update_rule(conn, user, rule["rule_id"], is_active=int(active), value=value,
                                                   level=level, targets=targets, message=message)
                            st.rerun()
                        except ValueError as error:
                            st.error(str(error))

    with tab_access:
        st.markdown("**Field permissions by role**")
        show_table(rbac.matrix())
        st.markdown("**What each field group covers**")
        show_table([{"Group": field, "Covers": text} for field, text in rbac.FIELDS.items()])
        st.markdown("**Actions by role**")
        show_table([{"Action": action, "Roles": ", ".join(roles)} for action, roles in rbac.ACTIONS.items()])

    with tab_audit:
        audit_panel(conn)


def main() -> None:
    conn = get_conn()
    if conn.execute("SELECT COUNT(*) FROM app_user").fetchone()[0] == 0:
        st.error("No users yet. Run `python seed.py` in this project folder first.")
        return

    user = auth.current_user()
    if user is None:
        login_form(conn)
        return
    role = user["role"]

    # Incidents that crossed their time limit since the last run are escalated now.
    escalation.sla_sweep(conn, db.SYSTEM)

    pages = ["Dashboard", "Incidents", "Report an incident", "Escalations", "Notifications"]
    if rbac.can(role, "evidence"):
        pages.append("Evidence vault")
    if role == "Admin":
        pages.append("Admin")
    elif rbac.allowed(role, "view_audit_log"):
        pages.append("Audit log")

    unread = sum(1 for row in db.notifications(conn, user["username"]) if not row["is_read"])
    labels = [f"Notifications ({unread} unread)" if page == "Notifications" else page for page in pages]
    with st.sidebar:
        st.title("Incident coordination")
        st.caption(f"Signed in as {user['full_name']} ({role})")
        page = st.radio("Go to", labels, label_visibility="collapsed")
        if st.button("Sign out", width="stretch"):
            auth.sign_out()
            st.rerun()
    page = "Notifications" if page.startswith("Notifications") else page

    if page == "Dashboard":
        page_dashboard(conn, user)
    elif page == "Incidents":
        page_incidents(conn, user)
    elif page == "Report an incident":
        page_report(conn, user)
    elif page == "Escalations":
        page_escalations(conn, user)
    elif page == "Notifications":
        page_notifications(conn, user)
    elif page == "Evidence vault":
        page_evidence_vault(conn, user)
    elif page == "Admin":
        page_admin(conn, user)
    else:
        st.subheader("Audit log")
        audit_panel(conn)


main()
