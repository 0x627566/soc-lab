**Alert ID:** 44 (SOC113)  
**Severity:** Low  
**Analyst:** Hussein AL-Musaibeli  
**Title:** Suspicious hh.exe Usage  
**SIEM:** HTB SOC Simulator

## 1.The 5 W's
**What:** `hh.exe` (Windows HTML Help Viewer) was executed to open `WinRAR.chm`, triggering a suspicious-process alert.  
**Who:** Source Host: BillPRD (172.16.17.47) -> File: `WinRAR.chm`  
**When:** 2021-01-31 13:59  
**Where:** Host BillPRD (172.16.17.47)  
**Why:** `hh.exe` is commonly flagged because CHM files can be abused to run malicious content; here it opened a legitimate WinRAR help file.

## 2.Analysis
**Attack pattern**: None — legitimate `hh.exe` usage opening a benign `WinRAR.chm` file.  
**Outcome**: Device action Allowed / malware analysis: Non-malicious (0/58 detections) / Not quarantined — no containment or isolation required.  
**MITRE ATT&CK**: N/A (False Positive — no malicious activity identified)

## 3.Log Evidence
**File Name:** WinRAR.chm  
**File Hash:** 07694464c25bac4ecdb365e928ffe1ff  
**File Size:** 306 KB  
**Source Hostname:** BillPRD  
**Source Address:** 172.16.17.47  
**Device Action:** Allowed

1. Hash reputation check: `07694464c25bac4ecdb365e928ffe1ff` — 0/58 detections

2. Malware analysis: `Non-malicious` | Quarantined: `Not Quarantined`

**Alert Classification:** False Positive