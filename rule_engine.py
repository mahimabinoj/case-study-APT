from mitre_mapping import MITRE_MAP

def detect(events):

    alerts = []
    seen = set()

    for event in events:

        if event["event_id"] == 1:

            msg = event["message"].lower()

            if "cmd.exe" in msg and "cmd" not in seen:
                alerts.append({
                    "alert": "Command shell execution",
                    "mitre": MITRE_MAP["cmd_execution"]
                })
                seen.add("cmd")

            if "powershell" in msg and "-enc" in msg and "ps" not in seen:
                alerts.append({
                    "alert": "Encoded PowerShell detected",
                    "mitre": MITRE_MAP["powershell_encoded"]
                })
                seen.add("ps")

            if "certutil" in msg and "cert" not in seen:
                alerts.append({
                    "alert": "Certutil download detected",
                    "mitre": MITRE_MAP["certutil_download"]
                })
                seen.add("cert")

            if "reg.exe" in msg and "reg" not in seen:
                alerts.append({
                    "alert": "Registry modification detected",
                    "mitre": MITRE_MAP["registry_persistence"]
                })
                seen.add("reg")

            if "whoami.exe" in msg and "whoami" not in seen:
                alerts.append({
                    "alert": "User discovery detected",
                    "mitre": MITRE_MAP["account_discovery"]
                })
                seen.add("whoami")

            if "hostname.exe" in msg and "host" not in seen:
                alerts.append({
                    "alert": "System info discovery",
                    "mitre": MITRE_MAP["system_info"]
                })
                seen.add("host")

    return alerts