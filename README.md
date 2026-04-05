# APT Detection System using Sysmon and Graph Analysis

## Overview
This project detects Advanced Persistent Threat (APT) behavior using:
- Sysmon logs
- Python-based log parsing
- Graph-based attack visualization
- MITRE ATT&CK mapping

## Features
- Detects suspicious processes (cmd, PowerShell, certutil)
- Maps behavior to MITRE ATT&CK techniques
- Builds process provenance graph using NetworkX
- Visualizes attack chain

## Technologies Used
- Python
- Sysmon
- NetworkX
- Matplotlib
- Atomic Red Team

## How to Run

### 1. Run Atomic Tests
```powershell
Invoke-AtomicTest T1059 -TestNumbers 1
Invoke-AtomicTest T1059.001 -TestNumbers 1
Invoke-AtomicTest T1033 -TestNumbers 1
Invoke-AtomicTest T1082 -TestNumbers 1
Invoke-AtomicTest T1547.001 -TestNumbers 1
