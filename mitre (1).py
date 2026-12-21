"""MITRE ATT&CK Enterprise mapping (technique IDs/names as used in ATT&CK v14)."""
TECHNIQUES = {
    "T1566": ("Initial Access", "Phishing", "Block at email gateway / web proxy."),
    "T1071": ("Command and Control", "Application Layer Protocol", "Add to egress firewall blocklist."),
    "T1046": ("Discovery", "Network Service Discovery", "Apply rate-limit or drop rules at the perimeter."),
    "T1190": ("Initial Access", "Exploit Public-Facing Application", "Update IPS signatures."),
    "T1105": ("Command and Control", "Ingress Tool Transfer", "Block URL/domain at proxy; hunt for downloads."),
    "T1568.002": ("Command and Control", "Dynamic Resolution: Domain Generation Algorithms", "Sinkhole / block at DNS."),
    "T1059": ("Execution", "Command and Scripting Interpreter", "Push the hash to endpoint EDR agents for blocking / isolation."),
    "T1486": ("Impact", "Data Encrypted for Impact", "Push the hash to endpoint EDR agents for system isolation."),
}
CATEGORY_MAP = {"Phishing": "T1566", "C2": "T1071", "Scanning": "T1046",
                "Malware": "T1105", "Suspicious": "T1568.002"}


def map_technique(category: str, ioc_type: str, verdict: str) -> str | None:
    # A bare file hash says nothing about the technique (e.g. ransomware vs. a script), so
    # hashes are only mapped when a feed/analyst has already assigned a malicious category.
    if verdict in ("Benign", "Unknown"):
        return None
    if ioc_type == "hash":
        return "T1059"           # malicious file hash: execution technique, defence = EDR hash blocklist
    return CATEGORY_MAP.get(category)


def describe(tid: str | None) -> dict | None:
    if not tid or tid not in TECHNIQUES:
        return None
    tactic, name, action = TECHNIQUES[tid]
    return {"id": tid, "tactic": tactic, "name": name, "defense": action}
