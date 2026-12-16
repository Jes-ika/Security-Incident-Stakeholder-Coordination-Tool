"""Lists the app and the seed data share."""

SITES = [
    "FC-N1", "FC-N2", "FC-W1", "FC-W2", "FC-S1", "FC-S2", "FC-E1", "FC-C1",
    "Head office", "Returns hub Z-07",
]

# Must match the categories in legal.LEGAL_MAP.
CATEGORIES = [
    "Theft by outsider",
    "Theft by employee",
    "Pilferage in transit",
    "Fake delivery / customer fraud",
    "Receiving stolen goods",
    "Misappropriation of unclaimed goods",
    "Vandalism / damage to property",
    "Trespass / forced entry",
    "Data breach",
    "Cyber intrusion",
    "Other",
]

SEVERITIES = ["Low", "Medium", "High", "Critical"]
STATUSES = ["Open", "Under investigation", "Contained", "Closed"]
FIR_STATUSES = ["Not filed", "Draft ready", "Filed", "Charge-sheet filed"]
EVIDENCE_TYPES = ["CCTV footage", "Photo", "Document", "Log export", "Physical item", "Other digital"]
CUSTODY_ACTIONS = [
    "Collected", "Sealed", "Transferred", "Accessed", "Verified", "Unsealed", "Dispatched", "Returned to store",
]
