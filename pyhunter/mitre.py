"""Sous-ensemble MITRE ATT&CK utilisé par PyHunter (techniques -> tactique, nom)."""

TECHNIQUES = {
    "T1110":     ("Credential Access", "Brute Force"),
    "T1110.001": ("Credential Access", "Brute Force: Password Guessing"),
    "T1110.003": ("Credential Access", "Brute Force: Password Spraying"),
    "T1078":     ("Initial Access / Persistence", "Valid Accounts"),
    "T1021.001": ("Lateral Movement", "Remote Services: Remote Desktop Protocol"),
    "T1021.004": ("Lateral Movement", "Remote Services: SSH"),
    "T1046":     ("Discovery", "Network Service Discovery"),
    "T1595.001": ("Reconnaissance", "Active Scanning: Scanning IP Blocks"),
    "T1595.002": ("Reconnaissance", "Active Scanning: Vulnerability Scanning"),
    "T1071.004": ("Command and Control", "Application Layer Protocol: DNS"),
    "T1568.002": ("Command and Control", "Dynamic Resolution: Domain Generation Algorithms"),
    "T1048.003": ("Exfiltration", "Exfiltration Over Unencrypted Non-C2 Protocol"),
}


def lookup(technique_id: str) -> dict:
    tactic, name = TECHNIQUES.get(technique_id, ("Inconnue", "Technique non référencée"))
    return {
        "id": technique_id,
        "tactique": tactic,
        "nom": name,
        "url": "https://attack.mitre.org/techniques/" + technique_id.replace(".", "/") + "/",
    }
