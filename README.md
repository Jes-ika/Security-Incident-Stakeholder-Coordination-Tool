# Security Incident & Stakeholder Coordination Tool

When a warehouse theft, a parcel fraud or a data breach happens, Security, HR,
Legal, IT, Finance and Operations each need a different slice of the same
case. In practice that slice travels by email and WhatsApp, and evidence gets
edited, lost or forwarded to people who should not have it.

This tool keeps one incident record and decides, per role, who sees what:

- **Role-based access control.** Each role sees only the fields its job needs.
- **Auto-escalation.** Rules raise an incident and notify the right roles when
  the severity, loss, people involved, category, FIR status or time open say
  it must go up.
- **Legal tagging.** The category suggests the sections of the Bharatiya Nyaya
  Sanhita (BNS) that fit, with the old IPC numbers kept for reference. Tags
  stay "suggestions" until Legal confirms them.
- **Evidence vault.** Every file is hashed with SHA-256, and every custody
  event is chained to the one before it, so a tampered file, an edited custody
  record or a deleted one is detected.
- **Audit log.** Every action is logged in a hash chain of its own.

## Run it

```bash
pip install -r requirements.txt
python seed.py                 # once: builds the demo database and sample evidence
pytest                         # 28 checks
streamlit run app.py
```

Demo accounts, all with the password `demo1234`:

| Username | Role | Sees |
|---|---|---|
| `security` | Security lead | Everything, plus the audit log |
| `admin` | Administrator | Everything, plus user and rule management |
| `hr` | HR manager | People involved, evidence; no money, legal tags, FIR or notes |
| `legal` | Legal counsel | Legal tags (can confirm them), FIR, evidence, notes, money |
| `finance` | Finance manager | Money only; no evidence, people, tags or notes |
| `it` | IT lead | Evidence (digital); no people, money, tags, FIR or notes |
| `ops` | Operations manager | Status; can report incidents |

Sign in as `hr`, open an incident, and the money, legal tags, FIR and notes
all read "Restricted". Sign in as `finance` and the people involved do.

## A five-minute demo

1. Sign in as `security` → **Escalations**. The sample data already raised
   several: a Critical theft with an employee involved went to the security
   manager, the group security head, and HR; a ₹1,25,000 loss brought in
   Finance; a filed FIR notified Legal; two Critical incidents open longer
   than 4 hours went up one more level.
2. **Incidents** → open `INC-0002` (the picker on camera 14). The legal tags
   read *suggested, not yet confirmed by Legal*: BNS 303 (theft), BNS 306
   (theft by a clerk or servant) and BNS 316(4) (criminal breach of trust by a
   clerk or servant).
3. **Evidence → Integrity check → Run the check.** The file re-hashes to the
   recorded value and the custody chain recomputes cleanly.
4. Sign in as `hr` and open the same incident. People involved: visible.
   Everything else money- or law-related: Restricted.
5. Sign in as `legal`, open the incident, tick "Confirm the tags" and save.
6. Sign in as `admin` → **Admin → Audit log**. Every one of those steps is
   there, and the chain check reports it intact.
7. To see tampering detected: open `data/evidence/` in a text editor, change
   one character in `0005_terminal_T14_logs.txt`, then run the integrity check
   on that item. It reports "File changed since collection".

## How each part works

### Access control (`rbac.py`)

Seven roles, eight groups of fields, three permissions (`full`, `read`,
`none`) and a list of actions per role. `rbac.redact()` returns a copy of an
incident with every hidden field replaced by a notice naming the roles that
can see it. The stored record is never changed. The matrix:

| Role | Basics | Status | People involved | Money | Legal tags | FIR | Evidence | Notes |
|---|---|---|---|---|---|---|---|---|
| Admin, Security | full | full | full | full | full | full | full | full |
| HR | read | read | full | none | none | none | read | none |
| Legal | read | read | none | read | full | full | read | full |
| Finance | read | none | none | full | none | none | none | none |
| IT | read | read | none | none | none | none | read | none |
| Ops | read | full | none | none | none | none | none | none |

### Legal tagging (`legal.py`)

India replaced the Indian Penal Code with the Bharatiya Nyaya Sanhita on
1 July 2024, so tags point at BNS sections and keep the old IPC numbers only
as a reference column. The distinction worth knowing:

- **Theft (BNS 303, formerly IPC 378/379)**: someone takes property dishonestly
  without having been trusted with it. An outsider walking off with a parcel.
- **Criminal breach of trust (BNS 316, formerly IPC 405/406)**: someone who was
  *entrusted* with the property misappropriates it. A courier or warehouse
  keeper (316(3), formerly IPC 407) or an employee (316(4), formerly IPC 408).
- **Theft by a clerk or servant (BNS 306, formerly IPC 381)**: a stronger
  charge for an employee who had access to the goods as part of the job.

Cyber categories point at the IT Act 2000 and the DPDP Act 2023.

The map is a starting point, not legal advice. The app says so on every
incident, and a tag is marked as a suggestion until Legal confirms it.

### Escalation (`escalation.py`)

Six rules are seeded, and an admin can change the thresholds, targets and
messages:

| Rule | Fires when | Notifies |
|---|---|---|
| Critical incident | severity is Critical | Security, Admin |
| Large loss | loss is ₹1,00,000 or more | Security, Finance, Admin |
| Employee involved | anyone is recorded as involved | HR |
| Cyber or data incident | category is Data breach or Cyber intrusion | IT, Security |
| FIR filed | FIR status becomes Filed | Legal, Admin |
| SLA breached | open longer than 4h (Critical), 12h (High), 24h (Medium), 72h (Low) | Security, Admin |

Rules are re-checked whenever an incident is created or changed; the time
limit is re-checked every time the app runs. Each rule fires once per
incident, so nobody is spammed twice for the same thing.

### Evidence vault (`evidence.py`)

Two protections that are often confused:

- **The file hash** shows the bytes are the ones that were collected.
- **The custody chain** shows who held the evidence, when and why. Each event's
  hash includes the previous event's hash, and the first is anchored to the
  evidence's own hash. Edit an earlier event and every hash after it stops
  matching.

A physical item recorded without a photo is anchored to its seal number
instead of a file.

### Audit log (`db.py`)

Every sign-in, change, escalation, evidence action and acknowledgement is
appended with the previous entry's hash folded into its own. Deleting an entry
in the middle breaks the chain after it.

## Honest limits

- **This is a demo, not a hardened system.** Access control is enforced in the
  application layer of a Streamlit app. A production system needs
  authentication handled by a server, HTTPS, rate limiting and a real database.
  The demo password is in this README.
- **A hash is not admissibility.** A SHA-256 shows the bytes are unchanged. It
  does not prove where they came from. In India, admissibility of an
  electronic record rests on the certificate under section 63 of the
  Bharatiya Sakshya Adhiniyam 2023 (formerly section 65B of the Evidence Act),
  which Legal prepares.
- **Deleting the last custody event of a chain is not detectable** from the
  hashes alone, because nothing after it depends on it. Exporting the log to a
  second place closes that gap.
- **The legal map is a starting point.** Which sections apply is for Legal and
  the police to decide.

## Files

```
config.py         sites, categories, statuses and other lists
schema.sql        tables
db.py             connection, incident queries, audit log
auth.py           password hashing (salted PBKDF2) and the session
rbac.py           the permission matrix and redaction
legal.py          category -> BNS section map
escalation.py     rules, SLA check, notifications
evidence.py       hashing, custody chain, integrity check, exports
seed.py           demo users, incidents, evidence
app.py            Streamlit front-end
tests/            pytest checks
data/             created at run time (git-ignored): database and evidence files
```
