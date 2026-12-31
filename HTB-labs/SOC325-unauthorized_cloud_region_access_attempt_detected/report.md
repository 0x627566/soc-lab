**Alert ID:** 303 (SOC325)  
**Severity:** Low  
**Analyst:** Hussein AL-Musaibeli  
**Title:** Unauthorized Cloud Region Access Attempt Detected  
**SIEM:** HTB SOC Simulator

## 1.The 5 W's
**What:** Repeated POST requests to the `/accounts/login` endpoint from an unauthorized cloud region.  
**Who:** Source IP: 134.209.145.73 -> Target User: test@letsdefend.io  
**When:** 2024-09-24 05:21  
**Where:** Destination: 52.15.206.21 (app.letsdefend.io, Linux)  
**Why:** Too many access attempts with the same user were detected in a short period of time from an unused/unsupported (unauthorized) cloud region.

## 2.Analysis
**Attack pattern**: Web attack — repeated login attempts against `/accounts/login` from an unauthorized cloud region (defense evasion via unused/unsupported cloud region).  
**Outcome**: Blocked by firewall; proxy returned HTTP 403 (512 bytes) / No successful access confirmed.  
**MITRE ATT&CK**: T1535 - Unused/Unsupported Cloud Regions

## 3.Log Evidence
**Source Address:** 134.209.145.73  
**Destination Address:** 52.15.206.21  
**Username:** test@letsdefend.io  
**Request URL:** `POST /accounts/login HTTP/1.1 403 512`  
**Device Action:** Blocked

1. Firewall log: source `134.209.145.73` -> destination `52.15.206.21` — action `Blocked`

2. Proxy log: `POST /accounts/login HTTP/1.1` — status `403`, response size `512 bytes` — username `test@letsdefend.io`