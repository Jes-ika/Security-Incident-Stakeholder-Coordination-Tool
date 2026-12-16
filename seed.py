"""Create the demo database: users, the legal map, escalation rules, sample incidents and evidence.

Run once before the app:  python seed.py

It replaces any existing demo database and evidence files. Every account uses
the same demo password; this is a demo, not something to expose to a network.
"""
from __future__ import annotations

import io
import shutil
from datetime import datetime, timedelta

import auth
import db
import escalation
import evidence
import legal

DEMO_PASSWORD = "demo1234"

# username, full name, role
DEMO_USERS = [
    ("admin", "System Administrator", "Admin"),
    ("security", "Security Lead", "Security"),
    ("hr", "HR Manager", "HR"),
    ("legal", "Legal Counsel", "Legal"),
    ("finance", "Finance Manager", "Finance"),
    ("it", "IT Lead", "IT"),
    ("ops", "Operations Manager", "Ops"),
]


def actor(username: str) -> dict:
    return {"username": username, "role": next(role for user, _, role in DEMO_USERS if user == username)}


SECURITY, LEGAL, IT = actor("security"), actor("legal"), actor("it")

SAMPLES = [
    dict(
        key="stone",
        title="Phone swapped for a stone in transit",
        category="Pilferage in transit",
        severity="High",
        site="FC-W1",
        hours_ago=30,
        status="Under investigation",
        reported_by="security",
        description="A customer in Z-02 opened a sealed box and found a stone and a phone-shaped cardboard "
                    "insert. The lane is served by vendor V-03. The customer's unboxing video is with support.",
        suspects=[],
        loss_value=48500,
        fir_status="Filed",
        fir_number="0117/2026",
        police_station="Sector 12 police station",
        legal_confirmed=True,
        assigned_to="security",
    ),
    dict(
        key="picker",
        title="Picker seen concealing earbuds on camera 14",
        category="Theft by employee",
        severity="Critical",
        site="FC-N1",
        hours_ago=6,
        reported_hours_ago=6,  # reported immediately, so the 4-hour Critical limit has passed
        status="Open",
        reported_by="ops",
        description="Camera 14 shows a picker placing two earbud boxes into a waist bag before the break. "
                    "Two more boxes are unaccounted for in the same pick wave.",
        suspects=["EMP-1042, picker, night shift"],
        loss_value=125000,
        assigned_to="security",
    ),
    dict(
        key="fake_delivery",
        title="Delivery attempts marked failed that never happened",
        category="Fake delivery / customer fraud",
        severity="Medium",
        site="Returns hub Z-07",
        hours_ago=52,
        status="Open",
        reported_by="ops",
        description="Eleven COD orders to Z-19 were marked 'customer unavailable' within the same hour by one "
                    "rider. Customers say nobody came. The parcels later showed delivery scans.",
        suspects=["Rider R-2211, vendor V-07"],
        loss_value=22400,
    ),
    dict(
        key="data_breach",
        title="Customer details found on a public paste site",
        category="Data breach",
        severity="Critical",
        site="Head office",
        hours_ago=9,
        reported_hours_ago=9,
        status="Under investigation",
        reported_by="it",
        description="A file with 3,400 order records (name, phone, address) matching our order database was "
                    "posted publicly. The source of the copy is not yet known.",
        suspects=[],
        loss_value=None,
        assigned_to="it",
    ),
    dict(
        key="cable",
        title="Cable stolen from a truck in bay 4",
        category="Theft by outsider",
        severity="High",
        site="FC-S2",
        hours_ago=18,
        status="Open",
        reported_by="ops",
        description="Two men cut the power cable of a stationary truck in bay 4 and left on a two-wheeler. "
                    "Gate camera 03 has the vehicle partly in frame.",
        suspects=[],
        loss_value=36000,
    ),
    dict(
        key="terminal",
        title="Warehouse terminal running an unknown remote-access tool",
        category="Cyber intrusion",
        severity="High",
        site="FC-W2",
        hours_ago=26,
        status="Contained",
        reported_by="it",
        description="A dispatch terminal was found running a remote-access program that is not on the approved "
                    "list. It was disconnected from the network. The log export is attached.",
        suspects=[],
        loss_value=None,
        assigned_to="it",
    ),
    dict(
        key="trespass",
        title="Forced entry at the gate 2 storage room",
        category="Trespass / forced entry",
        severity="Medium",
        site="FC-E1",
        hours_ago=70,
        status="Under investigation",
        reported_by="security",
        description="The storage room next to gate 2 was found open with a broken latch. Nothing is confirmed "
                    "missing yet. The camera covering that door was angled away.",
        suspects=[],
        loss_value=8000,
    ),
    dict(
        key="unclaimed",
        title="Unclaimed phone taken from the returns desk",
        category="Misappropriation of unclaimed goods",
        severity="Low",
        site="FC-C1",
        hours_ago=120,
        status="Closed",
        reported_by="security",
        description="A phone returned as undelivered in September went missing from the returns desk. It was "
                    "recovered from the employee who took it; the disciplinary process is complete.",
        suspects=["EMP-0771, returns desk"],
        loss_value=18999,
        recovery_value=18999,
    ),
]


def ago(hours: float) -> str:
    return (datetime.now() - timedelta(hours=hours)).strftime("%Y-%m-%d %H:%M:%S")


def placeholder_frame(caption: str) -> bytes:
    """A dark frame with a caption, standing in for a CCTV still. Pillow ships with Streamlit."""
    try:
        from PIL import Image, ImageDraw
    except ImportError:  # pragma: no cover
        return caption.encode("utf-8")
    frame = Image.new("RGB", (640, 360), color=(28, 28, 30))
    ImageDraw.Draw(frame).text((24, 24), caption, fill=(230, 230, 230))
    buffer = io.BytesIO()
    frame.save(buffer, format="PNG")
    return buffer.getvalue()


DEMO_LOG = (
    "time,host,event,detail\n"
    "02:11:07,T-14,process_start,\"C:\\\\Users\\\\dispatch\\\\AppData\\\\rvtool.exe\"\n"
    "02:11:09,T-14,network,\"outbound 203.0.113.44:443 (documentation address)\"\n"
    "02:14:52,T-14,process_start,\"cmd.exe /c whoami\"\n"
    "03:02:10,T-14,network,\"outbound 203.0.113.44:443\"\n"
)


def add_demo_evidence(conn, ids: dict[str, int]) -> None:
    # 1. Pilferage: a camera still and the parcel itself as a sealed physical item.
    still = evidence.add_evidence(
        conn, SECURITY, ids["stone"], "Photo", "Still from dispatch bay camera 07", "FC-W1 CCTV server",
        "Frame showing the parcel on the outbound belt with the seal already broken.",
        filename="camera_07_frame.png",
        content=placeholder_frame("CAM 07  FC-W1 dispatch bay  (demo frame, not real footage)"),
    )
    evidence.add_custody_event(conn, LEGAL, still, "Transferred", "security", "legal", "Legal office",
                               "Review before the FIR hearing")
    evidence.add_custody_event(conn, LEGAL, still, "Accessed", "legal", "legal", "Legal office",
                               "Compared the seal with the courier manifest")

    parcel = evidence.add_evidence(
        conn, SECURITY, ids["stone"], "Physical item", "Customer return parcel with stone",
        "Returns hub Z-07, shelf R-11",
        "Cardboard box, tape cut and resealed, containing one stone (about 300 g).", seal_number="SEAL-2026-0031",
    )
    evidence.add_custody_event(conn, SECURITY, parcel, "Sealed", "returns desk", "security", "FC-W1 evidence room",
                               "Sealed for handover to the police")

    # 2. Employee theft: camera footage and the pick-wave record.
    footage = evidence.add_evidence(
        conn, SECURITY, ids["picker"], "CCTV footage", "Camera 14 export, 02:10 to 02:40", "FC-N1 CCTV server",
        "Original export from the recorder; the working copy is separate.",
        filename="camera_14_export.png",
        content=placeholder_frame("CAM 14  FC-N1 aisle 3  (demo frame, not real footage)"),
    )
    evidence.add_custody_event(conn, SECURITY, footage, "Verified", "security", "security", "FC-W1 evidence room",
                               "Hash re-checked after export")
    evidence.add_evidence(
        conn, SECURITY, ids["picker"], "Document", "Pick wave 4481 record", "Warehouse management system",
        "Four earbud boxes picked under EMP-1042 in wave 4481.", filename="pick_wave_4481.csv",
        content=b"sku,description,picked_by,qty\nSKU-8811,earbuds,EMP-1042,2\nSKU-8811,earbuds,EMP-1042,2\n",
    )

    # 3. Cyber intrusion: the log export from the terminal.
    logs = evidence.add_evidence(
        conn, IT, ids["terminal"], "Log export", "Process and network log, terminal T-14", "Terminal T-14, FC-W2",
        "Process creation and outbound connection events, 24 hours.", filename="terminal_T14_logs.txt",
        content=DEMO_LOG.encode("utf-8"),
    )
    evidence.add_custody_event(conn, IT, logs, "Transferred", "it", "security", "Security office",
                               "Shared for the incident investigation")


def main() -> None:
    if db.DB_PATH.exists():
        db.DB_PATH.unlink()
    if db.EVIDENCE_DIR.exists():
        shutil.rmtree(db.EVIDENCE_DIR)

    conn = db.connect()
    db.init_db(conn)
    for username, full_name, role in DEMO_USERS:
        auth.create_user(conn, db.SYSTEM, username, full_name, role, DEMO_PASSWORD)
    legal.load_map(conn)
    escalation.load_rules(conn)

    ids = {}
    for sample in SAMPLES:
        tags = [tag["section"] for tag in legal.suggest(conn, sample["category"])]
        reporter = actor(sample["reported_by"])
        ids[sample["key"]] = db.create_incident(
            conn, reporter,
            title=sample["title"], category=sample["category"], severity=sample["severity"], status=sample["status"],
            site=sample["site"], occurred_at=ago(sample["hours_ago"]),
            reported_at=ago(sample.get("reported_hours_ago", 0)), description=sample["description"],
            suspects=sample["suspects"], loss_value=sample["loss_value"], recovery_value=sample.get("recovery_value", 0),
            legal_tags=tags, legal_confirmed_by="legal" if sample.get("legal_confirmed") else None,
            fir_status=sample.get("fir_status", "Not filed"), fir_number=sample.get("fir_number"),
            police_station=sample.get("police_station"), assigned_to=sample.get("assigned_to"),
        )
        db.audit(conn, reporter, "incident.created", ids[sample["key"]])
    add_demo_evidence(conn, ids)

    # Rules are checked whenever an incident is created or changed; this is that check for the sample data.
    raised = []
    for incident in db.incidents(conn):
        raised += escalation.fire(conn, db.SYSTEM, incident)

    conn.close()
    print(f"Demo database ready: {len(SAMPLES)} incidents, {len(raised)} escalations, evidence under data/evidence/")
    print("Demo accounts (password for all: %s)" % DEMO_PASSWORD)
    for username, full_name, role in DEMO_USERS:
        print(f"  {username:10s} {role:10s} {full_name}")


if __name__ == "__main__":
    main()
