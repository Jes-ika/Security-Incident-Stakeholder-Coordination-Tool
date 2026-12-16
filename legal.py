"""Suggest the legal sections that fit an incident's category.

India replaced the Indian Penal Code with the Bharatiya Nyaya Sanhita (BNS)
on 1 July 2024, so tags point at BNS sections and keep the old IPC numbers for
reference only. Cyber categories point at the IT Act 2000 and the DPDP Act
2023.

The map is a starting point for Legal, not legal advice. Which sections apply
is a decision for Legal and the police, so the app marks tags as suggestions
until Legal confirms them.
"""
from __future__ import annotations

import sqlite3

# category, section, offence, the law it replaced, when it applies
LEGAL_MAP = [
    ("Theft by outsider", "BNS 303", "Theft", "IPC 378 / 379", ""),
    ("Theft by outsider", "BNS 329", "Criminal trespass and house-trespass", "IPC 441 / 442 / 447",
     "if the person entered the premises unlawfully"),
    ("Theft by employee", "BNS 303", "Theft", "IPC 378 / 379", ""),
    ("Theft by employee", "BNS 306", "Theft by clerk or servant of property in the master's possession", "IPC 381",
     "stronger charge when handling the goods was part of the job"),
    ("Theft by employee", "BNS 316(4)", "Criminal breach of trust by a clerk or servant", "IPC 408",
     "when the goods were entrusted to the employee"),
    ("Pilferage in transit", "BNS 316(3)", "Criminal breach of trust by a carrier or warehouse-keeper", "IPC 407",
     "when a courier or 3PL was entrusted with the parcel"),
    ("Pilferage in transit", "BNS 303", "Theft", "IPC 378 / 379", ""),
    ("Fake delivery / customer fraud", "BNS 318(4)", "Cheating and dishonestly inducing delivery of property", "IPC 420", ""),
    ("Receiving stolen goods", "BNS 317", "Dishonestly receiving or retaining stolen property", "IPC 410 to 414", ""),
    ("Misappropriation of unclaimed goods", "BNS 314", "Dishonest misappropriation of property", "IPC 403", ""),
    ("Vandalism / damage to property", "BNS 324", "Mischief", "IPC 425 / 426 / 427", ""),
    ("Trespass / forced entry", "BNS 329", "Criminal trespass and house-trespass", "IPC 441 / 442 / 447 / 448", ""),
    ("Trespass / forced entry", "BNS 330", "House-trespass and house-breaking", "IPC 443 / 445", ""),
    ("Data breach", "DPDP Act 2023 s.8(6)", "Intimating a personal data breach to the Data Protection Board and to affected users",
     "new law, no predecessor", ""),
    ("Data breach", "IT Act 2000 s.66", "Computer related offences", "n/a", "if a system was accessed without authorisation"),
    ("Cyber intrusion", "IT Act 2000 s.43", "Damage to a computer or computer system after unauthorised access", "n/a", ""),
    ("Cyber intrusion", "IT Act 2000 s.66", "Computer related offences", "n/a", ""),
]


def load_map(conn: sqlite3.Connection) -> None:
    if conn.execute("SELECT COUNT(*) FROM legal_tag_map").fetchone()[0]:
        return
    conn.executemany(
        "INSERT INTO legal_tag_map (category, section, offence, former_law, applies_when) VALUES (?, ?, ?, ?, ?)",
        LEGAL_MAP,
    )
    conn.commit()


def suggest(conn: sqlite3.Connection, category: str) -> list[dict]:
    return [dict(row) for row in conn.execute(
        "SELECT section, offence, former_law, applies_when FROM legal_tag_map WHERE category = ? ORDER BY map_id",
        (category,),
    )]


def table(conn: sqlite3.Connection) -> list[dict]:
    return [dict(row) for row in conn.execute(
        "SELECT category, section, offence, former_law, applies_when FROM legal_tag_map ORDER BY map_id"
    )]


def titles(conn: sqlite3.Connection) -> dict[str, str]:
    """section -> offence, for showing a tag's meaning."""
    return {row["section"]: row["offence"] for row in conn.execute("SELECT section, offence FROM legal_tag_map")}
