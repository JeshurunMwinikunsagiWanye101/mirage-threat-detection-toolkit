# MITRE ATT&CK Coverage & Gap Report

- Catalog: `Bundled offline ATT&CK Enterprise reference subset (Mirage portfolio demonstration; not a live STIX feed)` (version `1.0-synthetic-subset`)
- Rules: **15** (mapped to known techniques: 15 / 100.0%)
- Techniques covered: **15 / 21** (71.43%)
- Tactics covered: **10 / 11**

## Coverage by Tactic

| Tactic ID | Tactic | Covered Techniques | Total Techniques | Rules | Status |
|---|---|---:|---:|---:|---|
| TA0001 | Initial Access | 2 | 2 | 3 | Covered |
| TA0002 | Execution | 4 | 5 | 4 | Covered |
| TA0003 | Persistence | 4 | 4 | 4 | Covered |
| TA0004 | Privilege Escalation | 4 | 5 | 4 | Covered |
| TA0005 | Defense Evasion | 2 | 4 | 2 | Covered |
| TA0006 | Credential Access | 1 | 2 | 2 | Covered |
| TA0007 | Discovery | 1 | 2 | 1 | Covered |
| TA0008 | Lateral Movement | 1 | 1 | 1 | Covered |
| TA0009 | Collection | 0 | 1 | 0 | GAP |
| TA0010 | Exfiltration | 5 | 5 | 5 | Covered |
| TA0011 | Command and Control | 2 | 3 | 2 | Covered |

## Coverage by Rule Category

| Category | Rules | Tactics | Techniques |
|---|---:|---|---|
| authentication | 3 | TA0001:3, TA0003:1, TA0004:1, TA0005:1, TA0006:2 | T1078, T1110 |
| exfiltration | 3 | TA0010:3 | T1041, T1048.003, T1567.002 |
| network | 3 | TA0008:1, TA0010:2, TA0011:2 | T1021.002, T1071.001, T1071.004 |
| persistence | 3 | TA0002:1, TA0003:3, TA0004:3 | T1053.005, T1543.003, T1547.001 |
| process | 3 | TA0002:3, TA0005:1, TA0007:1 | T1049, T1059, T1059.001, T1218.011 |

## Covered Techniques

| Technique | Name | Rules |
|---|---|---|
| T1021.002 | Remote Services: SMB/Windows Admin Shares | `NET-001` |
| T1041 | Exfiltration Over C2 Channel | `EXF-001` |
| T1048.003 | Exfiltration Over Alternative Protocol: Exfiltration Over Unencrypted Non-C2 Protocol | `EXF-002` |
| T1049 | System Network Connections Discovery | `PROC-003` |
| T1053.005 | Scheduled Task/Job: Scheduled Task | `PERS-002` |
| T1059 | Command and Scripting Interpreter | `PROC-003` |
| T1059.001 | Command and Scripting Interpreter: PowerShell | `PROC-001` |
| T1071.001 | Application Layer Protocol: Web Protocols | `NET-003` |
| T1071.004 | Application Layer Protocol: DNS | `NET-002` |
| T1078 | Valid Accounts | `AUTH-002` |
| T1110 | Brute Force | `AUTH-001`, `AUTH-003` |
| T1218.011 | System Binary Proxy Execution: Rundll32 | `PROC-002` |
| T1543.003 | Create or Modify System Process: Windows Service | `PERS-003` |
| T1547.001 | Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder | `PERS-001` |
| T1567.002 | Exfiltration Over Web Service: Exfiltration to Cloud Storage | `EXF-003` |

## Detection Gaps — Uncovered Techniques

| Technique | Name | Tactics |
|---|---|---|
| T1003 | OS Credential Dumping | Credential Access |
| T1005 | Data from Local System | Collection |
| T1055 | Process Injection | Privilege Escalation, Defense Evasion |
| T1070.004 | Indicator Removal: File Deletion | Defense Evasion |
| T1082 | System Information Discovery | Discovery |
| T1105 | Ingress Tool Transfer | Execution, Command and Control |

## Uncovered Tactics

- TA0009 — Collection
