"""Generate the synthetic JSONL telemetry datasets and expectation manifest.

All events are fabricated for offline detection engineering practice. IP addresses come
from RFC 5737 documentation ranges and hostnames use .example.local / .example.net /
.example.com. No real credentials, malware or production telemetry are included.
"""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATASETS = ROOT / "datasets"
TIMESTAMP = "2026-12-24T09:00:00Z"

WIN_LS_SECURITY = {"category": "event_log", "product": "windows", "service": "security"}
WIN_LS_SYSTEM = {"category": "event_log", "product": "windows", "service": "system"}
WIN_LS_PROC = {"category": "process_creation", "product": "windows", "service": "sysmon"}
WIN_LS_REG = {"category": "registry_event", "product": "windows", "service": "sysmon"}
WIN_LS_NET = {"category": "network_connection", "product": "windows", "service": "sysmon"}
WIN_LS_DNS = {"category": "dns_query", "product": "windows", "service": "sysmon"}
LINUX_LS = {"category": "authentication", "product": "linux", "service": "sshd"}
PROXY_LS = {"category": "proxy", "product": "network"}


def event(
    event_id: str, dataset: str, label: str, logsource: dict[str, str], data: dict[str, object]
) -> dict[str, object]:
    return {
        "event_id": event_id,
        "dataset": dataset,
        "label": label,
        "timestamp": TIMESTAMP,
        "logsource": logsource,
        "data": data,
    }


def windows_events() -> list[dict[str, object]]:
    e: list[dict[str, object]] = []
    d = "windows_sysmon"
    add = lambda eid, label, ls, data: e.append(event(eid, d, label, ls, data))

    # --- Process creation (Sysmon Event ID 1 shape) ---
    add("W-PROC-001", "benign", WIN_LS_PROC, {
        "EventID": 1, "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        "CommandLine": r"powershell.exe -File C:\Scripts\inventory.ps1",
        "ParentImage": r"C:\Windows\System32\cmd.exe", "User": r"CORP\svc_monitor",
    })
    add("W-PROC-002", "malicious", WIN_LS_PROC, {
        "EventID": 1, "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        "CommandLine": r"powershell.exe -nop -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAKQA",
        "ParentImage": r"C:\Windows\System32\cmd.exe", "User": r"CORP\alice",
    })
    add("W-PROC-003", "benign", WIN_LS_PROC, {
        "EventID": 1, "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        "CommandLine": r"powershell.exe -EncodedCommand SQBFAFgA",
        "ParentImage": r"C:\Tools\ansible.exe", "User": r"CORP\automation",
    })
    add("W-PROC-004", "malicious", WIN_LS_PROC, {
        "EventID": 1, "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        "CommandLine": r"powershell.exe -e SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAKQA",
        "ParentImage": r"C:\Windows\System32\cmd.exe", "User": r"CORP\alice",
    })
    add("W-PROC-005", "benign", WIN_LS_PROC, {
        "EventID": 1, "Image": r"C:\Windows\System32\rundll32.exe",
        "CommandLine": r"rundll32.exe shell32.dll,Control_RunDLL desk.cpl",
        "ParentImage": r"C:\Windows\explorer.exe", "User": r"CORP\bob",
    })
    add("W-PROC-006", "malicious", WIN_LS_PROC, {
        "EventID": 1, "Image": r"C:\Windows\System32\rundll32.exe",
        "CommandLine": r'rundll32.exe javascript:"\..\mshtml,RunHTMLApplication ";document.write()',
        "ParentImage": r"C:\Windows\System32\cmd.exe", "User": r"CORP\alice",
    })
    add("W-PROC-007", "malicious", WIN_LS_PROC, {
        "EventID": 1, "Image": r"C:\Windows\System32\rundll32.exe",
        "CommandLine": r'rundll32.exe "C:\Users\Public\payload.html",mshtml,RunHTMLApplication',
        "ParentImage": r"C:\Windows\System32\cmd.exe", "User": r"CORP\alice",
    })
    add("W-PROC-008", "benign", WIN_LS_PROC, {
        "EventID": 1, "Image": r"C:\Windows\System32\cmd.exe",
        "CommandLine": r"cmd.exe /c net use \\fileserver.internal.example.local\share",
        "ParentImage": r"C:\Program Files\Monitor\agent.exe", "User": r"CORP\svc_monitor",
    })
    add("W-PROC-009", "malicious", WIN_LS_PROC, {
        "EventID": 1, "Image": r"C:\Windows\System32\cmd.exe",
        "CommandLine": r"cmd.exe /c net view \\192.0.2.20",
        "ParentImage": r"C:\Windows\System32\cmd.exe", "User": r"CORP\alice",
    })
    add("W-PROC-010", "malicious", WIN_LS_PROC, {
        "EventID": 1, "Image": r"C:\Windows\System32\cmd.exe",
        "CommandLine": r"cmd.exe /c netstat -ano",
        "ParentImage": r"C:\Windows\System32\cmd.exe", "User": r"CORP\alice",
    })
    add("W-PROC-011", "benign", WIN_LS_PROC, {
        "EventID": 1, "Image": r"C:\Windows\System32\cmd.exe",
        "CommandLine": r"cmd.exe /c whoami",
        "ParentImage": r"C:\Windows\explorer.exe", "User": r"CORP\bob",
    })
    add("W-PROC-012", "malicious", WIN_LS_PROC, {
        "EventID": 1, "Image": r"C:\Windows\System32\schtasks.exe",
        "CommandLine": r'schtasks.exe /create /tn "UpdateCheck" /tr "C:\Users\Public\update.exe" /sc onlogon',
        "ParentImage": r"C:\Windows\System32\cmd.exe", "User": r"CORP\alice",
    })
    add("W-PROC-013", "benign", WIN_LS_PROC, {
        "EventID": 1, "Image": r"C:\Windows\System32\schtasks.exe",
        "CommandLine": r'schtasks.exe /create /tn "Nightly" /tr "C:\ApprovedMaintenance\backup.exe" /sc daily',
        "ParentImage": r"C:\Windows\System32\cmd.exe", "User": r"CORP\admin",
    })
    add("W-PROC-014", "benign", WIN_LS_PROC, {
        "EventID": 1, "Image": r"C:\Program Files\7-Zip\7z.exe",
        "CommandLine": r"7z.exe a C:\Backups\archive.7z C:\Reports",
        "ParentImage": r"C:\Windows\explorer.exe", "User": r"CORP\bob",
    })
    add("W-PROC-015", "benign", WIN_LS_PROC, {
        "EventID": 1, "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        "CommandLine": r"powershell.exe -enc IABXAHIAaQB0AGUALQBPAGsA",
        "ParentImage": r"C:\Windows\System32\cmd.exe", "User": r"CORP\admin",
    })
    add("W-PROC-016", "benign", WIN_LS_PROC, {
        "EventID": 1, "Image": r"C:\Windows\System32\cmd.exe",
        "CommandLine": r"cmd.exe /c net share",
        "ParentImage": r"C:\Windows\explorer.exe", "User": r"CORP\helpdesk",
    })

    # --- Registry event (Sysmon Event ID 13 shape) ---
    add("W-REG-001", "malicious", WIN_LS_REG, {
        "EventID": 13, "TargetObject": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Updater",
        "Details": r"C:\Users\Public\updater.exe", "Image": r"C:\Windows\System32\reg.exe",
        "User": r"CORP\alice",
    })
    add("W-REG-002", "benign", WIN_LS_REG, {
        "EventID": 13, "TargetObject": r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run\VendorAgent",
        "Details": r"C:\Program Files\Vendor\agent.exe", "Image": r"C:\Windows\System32\msiexec.exe",
        "User": r"CORP\SYSTEM",
    })
    add("W-REG-003", "benign", WIN_LS_REG, {
        "EventID": 13, "TargetObject": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\StartPage",
        "Details": "1", "Image": r"C:\Windows\explorer.exe", "User": r"CORP\bob",
    })
    add("W-REG-004", "benign", WIN_LS_REG, {
        "EventID": 12, "TargetObject": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\OldTool",
        "Details": "", "Image": r"C:\Windows\System32\reg.exe", "User": r"CORP\bob",
    })

    # --- Windows Security event log ---
    add("W-SEC-001", "malicious", WIN_LS_SECURITY, {
        "EventID": 4625, "LogonType": 3, "Status": "0xC000006A",
        "TargetUserName": "administrator", "SourceIpAddress": "192.0.2.44",
        "WorkstationName": "UNTRUSTED-WS",
    })
    add("W-SEC-002", "malicious", WIN_LS_SECURITY, {
        "EventID": 4625, "LogonType": 3, "Status": "0xC000006A",
        "TargetUserName": "admin", "SourceIpAddress": "192.0.2.44",
        "WorkstationName": "UNTRUSTED-WS",
    })
    add("W-SEC-003", "benign", WIN_LS_SECURITY, {
        "EventID": 4625, "LogonType": 3, "Status": "0xC000006A",
        "TargetUserName": "svc_backup", "SourceIpAddress": "10.0.0.20",
        "WorkstationName": "BACKUP-01",
    })
    add("W-SEC-004", "benign", WIN_LS_SECURITY, {
        "EventID": 4625, "LogonType": 2, "Status": "0xC000006A",
        "TargetUserName": "alice", "SourceIpAddress": "10.0.0.21",
        "WorkstationName": "WS-ALICE",
    })
    add("W-SEC-005", "malicious", WIN_LS_SECURITY, {
        "EventID": 4625, "LogonType": 10, "Status": "0xC000006A",
        "TargetUserName": "administrator", "SourceIpAddress": "192.0.2.44",
        "WorkstationName": "UNTRUSTED-WS",
    })
    add("W-SEC-006", "malicious", WIN_LS_SECURITY, {
        "EventID": 4624, "LogonType": 10, "Status": "0x0",
        "TargetUserName": "svc_deploy", "SourceIpAddress": "192.0.2.44",
        "WorkstationName": "UNTRUSTED-WS",
    })
    add("W-SEC-007", "benign", WIN_LS_SECURITY, {
        "EventID": 4624, "LogonType": 10, "Status": "0x0",
        "TargetUserName": "svc_deploy", "SourceIpAddress": "10.0.0.5",
        "WorkstationName": "JUMP-01",
    })
    add("W-SEC-008", "benign", WIN_LS_SECURITY, {
        "EventID": 4624, "LogonType": 3, "Status": "0x0",
        "TargetUserName": "svc_monitor", "SourceIpAddress": "10.0.0.20",
        "WorkstationName": "MONITOR-01",
    })
    add("W-SEC-009", "malicious", WIN_LS_SECURITY, {
        "EventID": 5140, "ShareName": "C$", "SourceIpAddress": "192.0.2.77",
        "SubjectUserName": r"CORP\alice", "WorkstationName": "UNTRUSTED-WS",
    })
    add("W-SEC-010", "malicious", WIN_LS_SECURITY, {
        "EventID": 5140, "ShareName": "ADMIN$", "SourceIpAddress": "198.51.100.23",
        "SubjectUserName": r"CORP\admin", "WorkstationName": "UNTRUSTED-02",
    })
    add("W-SEC-011", "benign", WIN_LS_SECURITY, {
        "EventID": 5140, "ShareName": "C$", "SourceIpAddress": "10.0.0.5",
        "SubjectUserName": r"CORP\admin", "WorkstationName": "JUMP-01",
    })
    add("W-SEC-012", "benign", WIN_LS_SECURITY, {
        "EventID": 5140, "ShareName": "Share", "SourceIpAddress": "192.0.2.10",
        "SubjectUserName": r"CORP\bob", "WorkstationName": "WS-BOB",
    })
    add("W-SEC-013", "benign", WIN_LS_SECURITY, {
        "EventID": 4698, "TaskName": r"\ApprovedMaintenance\Nightly",
        "SubjectUserName": r"CORP\admin", "WorkstationName": "JUMP-01",
    })

    # --- Windows System event log ---
    add("W-SYS-001", "malicious", WIN_LS_SYSTEM, {
        "EventID": 7045, "ServiceName": "UpdateAgent",
        "ServiceFilePath": r"C:\Windows\Temp\svc.exe", "ServiceType": "user mode service",
        "User": r"CORP\alice",
    })
    add("W-SYS-002", "benign", WIN_LS_SYSTEM, {
        "EventID": 7045, "ServiceName": "VendorSetup",
        "ServiceFilePath": r"C:\Windows\Temp\setup.exe", "ServiceType": "user mode service",
        "User": r"CORP\SYSTEM_TRUSTED_INSTALLER",
    })
    add("W-SYS-003", "benign", WIN_LS_SYSTEM, {
        "EventID": 7045, "ServiceName": "CorpAgent",
        "ServiceFilePath": r"C:\Program Files\Corp\agent.exe",
        "ServiceType": "user mode service", "User": r"CORP\admin",
    })
    add("W-SYS-004", "malicious", WIN_LS_SYSTEM, {
        "EventID": 7045, "ServiceName": "AuditHelper",
        "ServiceFilePath": r"C:\Users\Public\audit.exe",
        "ServiceType": "user mode service", "User": r"CORP\alice",
    })
    return e


def linux_events() -> list[dict[str, object]]:
    e: list[dict[str, object]] = []
    d = "linux_auth"
    add = lambda eid, label, data: e.append(event(eid, d, label, LINUX_LS, data))
    add("L-AUTH-001", "malicious", {
        "processname": "sshd", "message": "Failed password for root from 192.0.2.44 port 51234 ssh2",
        "src_ip": "192.0.2.44", "user": "root", "event_type": "failed_auth",
    })
    add("L-AUTH-002", "malicious", {
        "processname": "sshd", "message": "Failed password for root from 198.51.100.77 port 41000 ssh2",
        "src_ip": "198.51.100.77", "user": "root", "event_type": "failed_auth",
    })
    add("L-AUTH-003", "benign", {
        "processname": "sshd", "message": "Failed password for root from 10.0.0.5 port 40000 ssh2",
        "src_ip": "10.0.0.5", "user": "root", "event_type": "failed_auth",
    })
    add("L-AUTH-004", "benign", {
        "processname": "sshd", "message": "Failed password for alice from 192.0.2.44 port 41001 ssh2",
        "src_ip": "192.0.2.44", "user": "alice", "event_type": "failed_auth",
    })
    add("L-AUTH-005", "benign", {
        "processname": "sshd", "message": "Accepted password for alice from 10.0.0.5 port 40002 ssh2",
        "src_ip": "10.0.0.5", "user": "alice", "event_type": "accepted_auth",
    })
    add("L-AUTH-006", "malicious", {
        "processname": "sshd", "message": "Failed password for ROOT from 192.0.2.44 port 51235 ssh2",
        "src_ip": "192.0.2.44", "user": "ROOT", "event_type": "failed_auth",
    })
    add("L-AUTH-007", "malicious", {
        "processname": "sshd", "message": "Invalid user root from 192.0.2.44 port 51236",
        "src_ip": "192.0.2.44", "user": "root", "event_type": "invalid_user",
    })
    add("L-AUTH-008", "benign", {
        "processname": "sudo",
        "message": "alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/id",
        "src_ip": "10.0.0.21", "user": "alice", "event_type": "privilege_use",
    })
    add("L-AUTH-009", "benign", {
        "processname": "sshd",
        "message": "Connection closed by authenticating user alice 10.0.0.5 port 40002",
        "src_ip": "10.0.0.5", "user": "alice", "event_type": "session_close",
    })
    add("L-AUTH-010", "malicious", {
        "processname": "sshd",
        "message": "Accepted publickey for root from 192.0.2.44 port 51237 ssh2",
        "src_ip": "192.0.2.44", "user": "root", "event_type": "accepted_auth",
    })
    add("L-AUTH-011", "benign", {
        "processname": "sshd", "message": "Failed password for root from 10.0.0.5 port 40003 ssh2",
        "src_ip": "10.0.0.5", "user": "root", "event_type": "failed_auth",
    })
    add("L-AUTH-012", "benign", {
        "processname": "cron", "message": "session opened for user root by (uid=0)",
        "src_ip": "127.0.0.1", "user": "root", "event_type": "cron_session",
    })
    return e


def proxy_network_events() -> list[dict[str, object]]:
    e: list[dict[str, object]] = []
    d = "proxy_network"
    add = lambda eid, label, ls, data: e.append(event(eid, d, label, ls, data))

    # --- Proxy telemetry ---
    add("P-001", "malicious", PROXY_LS, {
        "DestinationHost": "uploads.dropbox.com", "DestinationPort": 443,
        "BytesSent": 12000000, "ProcessName": "powershell.exe",
        "User": r"CORP\alice", "UserAgent": "Mozilla/5.0", "Method": "POST",
    })
    add("P-002", "benign", PROXY_LS, {
        "DestinationHost": "uploads.dropbox.com", "DestinationPort": 443,
        "BytesSent": 3000000, "ProcessName": "chrome.exe",
        "User": r"CORP\bob", "UserAgent": "Mozilla/5.0", "Method": "POST",
    })
    add("P-003", "malicious", PROXY_LS, {
        "DestinationHost": "contoso-my.onedrive.live.com", "DestinationPort": 443,
        "BytesSent": 9000000, "ProcessName": "rclone.exe",
        "User": r"CORP\alice", "UserAgent": "rclone/1.65", "Method": "PUT",
    })
    add("P-004", "benign", PROXY_LS, {
        "DestinationHost": "files.internal.example.local", "DestinationPort": 443,
        "BytesSent": 90000000, "ProcessName": "backup.exe",
        "User": r"CORP\svc_backup", "UserAgent": "CorpBackup/2.1", "Method": "PUT",
    })
    add("P-005", "malicious", PROXY_LS, {
        "DestinationHost": "cdn.external.example.net", "DestinationPort": 443,
        "BytesSent": 72000000, "ProcessName": "powershell.exe",
        "User": r"CORP\alice", "UserAgent": "curl/8.0", "Method": "POST",
    })
    add("P-006", "malicious", PROXY_LS, {
        "DestinationHost": "ftp.external.example.net", "DestinationPort": 21,
        "BytesSent": 4500000, "ProcessName": "ftp.exe",
        "User": r"CORP\alice", "UserAgent": "WinSCP/5.21", "Method": "PUT",
    })
    add("P-007", "benign", PROXY_LS, {
        "DestinationHost": "ftp.partners.example.net", "DestinationPort": 21,
        "BytesSent": 2500000, "ProcessName": "chrome.exe",
        "User": r"CORP\bob", "UserAgent": "Mozilla/5.0", "Method": "PUT",
    })
    add("P-008", "benign", PROXY_LS, {
        "DestinationHost": "www.example.net", "DestinationPort": 443,
        "BytesSent": 12000, "ProcessName": "chrome.exe",
        "User": r"CORP\bob", "UserAgent": "Mozilla/5.0", "Method": "GET",
    })
    add("P-009", "malicious", PROXY_LS, {
        "DestinationHost": "storage.example.net", "DestinationPort": 443,
        "BytesSent": 30000000, "ProcessName": "powershell.exe",
        "User": r"CORP\alice", "UserAgent": "curl/8.0", "Method": "POST",
    })
    add("P-010", "benign", PROXY_LS, {
        "DestinationHost": "cdn.vendor.example.net", "DestinationPort": 443,
        "BytesSent": 60000000, "ProcessName": "uploader.exe",
        "User": r"CORP\admin", "UserAgent": "VendorUpload/1.0", "Method": "PUT",
    })
    add("P-011", "benign", PROXY_LS, {
        "DestinationHost": "onedrive.live.com", "DestinationPort": 443,
        "BytesSent": 100000, "ProcessName": "firefox.exe",
        "User": r"CORP\bob", "UserAgent": "Mozilla/5.0", "Method": "GET",
    })
    add("P-012", "malicious", PROXY_LS, {
        "DestinationHost": "api.dropbox.com", "DestinationPort": 443,
        "BytesSent": 50000, "ProcessName": "python.exe",
        "User": r"CORP\alice", "UserAgent": "python-requests/2.31", "Method": "POST",
    })
    add("P-013", "benign", PROXY_LS, {
        "DestinationHost": "files.internal.example.local", "DestinationPort": 443,
        "BytesSent": 1000000, "ProcessName": "sync.exe",
        "User": r"CORP\svc_monitor", "UserAgent": "CorpSync/1.0", "Method": "POST",
    })
    add("P-014", "benign", PROXY_LS, {
        "DestinationHost": "ftp.partners.example.net", "DestinationPort": 21,
        "BytesSent": 500000, "ProcessName": "ftp.exe",
        "User": r"CORP\bob", "UserAgent": "WinSCP/5.21", "Method": "PUT",
    })
    add("P-015", "malicious", PROXY_LS, {
        "DestinationHost": "ftp.external.example.net", "DestinationPort": 20,
        "BytesSent": 9000000, "ProcessName": "ftp.exe",
        "User": r"CORP\alice", "UserAgent": "WinSCP/5.21", "Method": "PUT",
    })
    add("P-016", "benign", PROXY_LS, {
        "DestinationHost": "mail.example.net", "DestinationPort": 443,
        "BytesSent": 2048, "ProcessName": "outlook.exe",
        "User": r"CORP\bob", "UserAgent": "Mozilla/5.0", "Method": "POST",
    })
    add("P-017", "benign", PROXY_LS, {
        "DestinationHost": "cdn.example.net", "DestinationPort": 443,
        "BytesSent": 45000000, "ProcessName": "chrome.exe",
        "User": r"CORP\bob", "UserAgent": "Mozilla/5.0", "Method": "POST",
    })
    add("P-018", "malicious", PROXY_LS, {
        "DestinationHost": "uploads.dropbox.com", "DestinationPort": 443,
        "BytesSent": 200000, "ProcessName": "curl.exe",
        "User": r"CORP\bob", "UserAgent": "curl/8.0", "Method": "POST",
    })
    add("P-019", "benign", PROXY_LS, {
        "DestinationHost": "storage.internal.example.local", "DestinationPort": 443,
        "BytesSent": 75000000, "ProcessName": "backup.exe",
        "User": r"CORP\svc_backup", "UserAgent": "CorpBackup/2.1", "Method": "PUT",
    })
    add("P-020", "benign", PROXY_LS, {
        "DestinationHost": "ftp.external.example.net", "DestinationPort": 21,
        "BytesSent": 20000, "ProcessName": "ftp.exe",
        "User": r"CORP\bob", "UserAgent": "curl/8.0", "Method": "GET",
    })

    # --- Sysmon network connections (Event ID 3 shape) ---
    add("P-NET-001", "malicious", WIN_LS_NET, {
        "EventID": 3, "Image": r"C:\Users\Public\beacon.exe",
        "DestinationIp": "192.0.2.99", "DestinationPort": 4444,
        "Protocol": "tcp", "User": r"CORP\alice",
    })
    add("P-NET-002", "malicious", WIN_LS_NET, {
        "EventID": 3, "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        "DestinationIp": "198.51.100.55", "DestinationPort": 9001,
        "Protocol": "tcp", "User": r"CORP\alice",
    })
    add("P-NET-003", "benign", WIN_LS_NET, {
        "EventID": 3, "Image": r"C:\Program Files\App\app.exe",
        "DestinationIp": "10.0.0.30", "DestinationPort": 8443,
        "Protocol": "tcp", "User": r"CORP\svc_monitor",
    })
    add("P-NET-004", "benign", WIN_LS_NET, {
        "EventID": 3, "Image": r"C:\Program Files\Google\Chrome\chrome.exe",
        "DestinationIp": "192.0.2.10", "DestinationPort": 443,
        "Protocol": "tcp", "User": r"CORP\bob",
    })
    add("P-NET-005", "benign", WIN_LS_NET, {
        "EventID": 3, "Image": r"C:\Program Files\VendorSupport\support.exe",
        "DestinationIp": "198.51.100.80", "DestinationPort": 4444,
        "Protocol": "tcp", "User": r"CORP\admin",
    })

    # --- Sysmon DNS queries (Event ID 22 shape) ---
    add("P-DNS-001", "malicious", WIN_LS_DNS, {
        "EventID": 22, "Query": "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9.tunnel.example.net",
        "QueryLength": 93, "Image": r"C:\Users\Public\beacon.exe", "User": r"CORP\alice",
    })
    add("P-DNS-002", "benign", WIN_LS_DNS, {
        "EventID": 22, "Query": "status.health.tunnel.example.net",
        "QueryLength": 38, "Image": r"C:\Program Files\Browser\browser.exe", "User": r"CORP\bob",
    })
    add("P-DNS-003", "malicious", WIN_LS_DNS, {
        "EventID": 22, "Query": "shortkey.tunnel.example.net",
        "QueryLength": 32, "Image": r"C:\Users\Public\beacon.exe", "User": r"CORP\alice",
    })
    add("P-DNS-004", "benign", WIN_LS_DNS, {
        "EventID": 22, "Query": "update.microsoft.example.com",
        "QueryLength": 30, "Image": r"C:\Windows\System32\svchost.exe", "User": r"CORP\SYSTEM",
    })
    return e


EXPECTATIONS: dict[str, list[str]] = {
    "AUTH-001": ["W-SEC-001", "W-SEC-002", "W-SEC-005"],
    "AUTH-002": ["W-SEC-006"],
    "AUTH-003": ["L-AUTH-001", "L-AUTH-002", "L-AUTH-006", "L-AUTH-007"],
    "PROC-001": ["W-PROC-002", "W-PROC-004"],
    "PROC-002": ["W-PROC-006", "W-PROC-007"],
    "PROC-003": ["W-PROC-009", "W-PROC-010"],
    "PERS-001": ["W-REG-001"],
    "PERS-002": ["W-PROC-012"],
    "PERS-003": ["W-SYS-001", "W-SYS-004"],
    "NET-001": ["W-SEC-009", "W-SEC-010"],
    "NET-002": ["P-DNS-001", "P-DNS-003"],
    "NET-003": ["P-NET-001", "P-NET-002"],
    "EXF-001": ["P-005", "P-009"],
    "EXF-002": ["P-006", "P-015"],
    "EXF-003": ["P-001", "P-003", "P-012", "P-018"],
}



import os


def _require(condition: bool, detail: object = "demo check failed") -> None:
    """Fail the demo loudly (works under `python -O`, unlike bare assert)."""
    if not condition:
        raise SystemExit(f"Demo check failed: {detail}")


_DEMO_PASSWORDS = {
    "admin": os.environ.get("MIRAGE_DEMO_ADMIN_PASSWORD", "MirageAdmin!2026"),
    "analyst": os.environ.get("MIRAGE_DEMO_ANALYST_PASSWORD", "MirageAnalyst!2026"),
    "viewer": os.environ.get("MIRAGE_DEMO_VIEWER_PASSWORD", "MirageViewer!2026"),
}

def main() -> None:
    DATASETS.mkdir(parents=True, exist_ok=True)
    groups = {
        "windows_sysmon.jsonl": windows_events(),
        "linux_auth.jsonl": linux_events(),
        "proxy_network.jsonl": proxy_network_events(),
    }
    all_ids: set[str] = set()
    for filename, records in groups.items():
        for rec in records:
            _require(rec["event_id"] not in all_ids, f"duplicate {rec['event_id']}")
            all_ids.add(str(rec["event_id"]))
        path = DATASETS / filename
        path.write_text(
            "\n".join(json.dumps(rec, ensure_ascii=False) for rec in records) + "\n",
            encoding="utf-8",
        )
        print(f"Wrote {path.relative_to(ROOT).as_posix()}: {len(records)} events")
    for rule_id, ids in EXPECTATIONS.items():
        unknown = set(ids) - all_ids
        _require(not unknown, f"{rule_id}: unknown event IDs {unknown}")
    manifest = {
        "version": 1,
        "description": (
            "Synthetic expectation manifest: rule_id -> event IDs that should be detected "
            "(true positives or deliberate false-negative gap cases). Matches on benign events "
            "not listed here are scored as false positives."
        ),
        "expected_matches": EXPECTATIONS,
    }
    out = DATASETS / "expectations.json"
    out.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {out.relative_to(ROOT).as_posix()}: {len(EXPECTATIONS)} rules, {len(all_ids)} total events")


if __name__ == "__main__":
    main()
