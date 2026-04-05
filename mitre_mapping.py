MITRE_MAP = {

    "cmd_execution": {
        "technique": "T1059",
        "name": "Command Interpreter",
        "tactic": "Execution"
    },

    "powershell_encoded": {
        "technique": "T1059.001",
        "name": "PowerShell",
        "tactic": "Execution"
    },

    "certutil_download": {
        "technique": "T1105",
        "name": "Ingress Tool Transfer",
        "tactic": "Command and Control"
    },

    "account_discovery": {
        "technique": "T1033",
        "name": "Account Discovery",
        "tactic": "Discovery"
    },

    "system_info": {
        "technique": "T1082",
        "name": "System Information Discovery",
        "tactic": "Discovery"
    },

    "registry_persistence": {
        "technique": "T1547.001",
        "name": "Registry Run Keys / Startup Folder",
        "tactic": "Persistence"
    }
}