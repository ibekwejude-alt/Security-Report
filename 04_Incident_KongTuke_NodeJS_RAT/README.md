# Forensic Triage Case Study: KongTuke Staged Node.js RAT & Native Loader Investigation

* **Evidence Dataset:** `kongtuke/2026-09-11-forensic-analysis-files/`
* **Investigation Workflow:** Automated multi-track static triage via custom Cline playbooks (`/discover.md` and `/triage.md`) using `pyghidra-mcp` (Track A), `monodis` (Track B), and local `webcrack` + static inspection (Track C)
* **Overall Assessment:** **Malicious (High Confidence)** — Persistent Node.js-hosted JavaScript RAT masquerading as a PDF (`reader.pdf`), paired with a suspicious native x64 loader library (`vclimg370.bpl`) and a benign third-party `.NET` screen-capture utility (`screenCapture_1.3.2.exe`) staged in user-writable `AppData` paths

---

## Executive Summary

Static forensic triage of the `2026-09-11-forensic-analysis-files` evidence directory uncovered a multi-artifact user-space intrusion anchored by a portable Node.js runtime (`node-v22.23.1-win-x64`). A Windows Registry Run-key export dated `9/11/2026 - 8:07 PM` establishes persistence under `HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run` via a value named `Microsoft`, invoking `node.exe` to execute `reader.pdf`. Despite its `.pdf` extension, `reader.pdf` is an `80,441`-byte single-line obfuscated JavaScript payload. Local deobfuscation with `webcrack` exposed 9 hardcoded C2 domains, 3 C2 IPv4 addresses, HTTP beaconing with dynamic cookies/paths, host/process/ARP enumeration, desktop PNG screenshot capture, `AppData`/`LocalAppData` file drops, and `rundll32.exe` proxy execution.

Parallel triage of neighboring `AppData` binaries separated active threats from benign tooling. A `20,992`-byte x64 DLL/package library in `AppData\Roaming` (`vclimg370.bpl`) was flagged **Suspicious (High Confidence)** after static decompilation and string inspection revealed direct `VirtualProtect`/`VirtualQuery`/`LoadLibraryA`/`GetProcAddress` imports alongside unimported string references to `WinHttpOpen`, `WinHttpSendRequest`, `BCryptDecrypt`, `CreateThread`, `VirtualAlloc`, `"Mozilla/5.0"`, and `SUOMI_AGENT`, indicating dynamic API resolution for network/crypto loader behavior. Conversely, `screenCapture_1.3.2.exe` (`12,800` bytes in `AppData\Local\Temp\screenCapture\`) was routed to Track B (`monodis`) and verified as a **Benign** `.NET` screen-capture utility calling standard P/Invoke imaging APIs with no C2, persistence, or injection code—likely leveraged as a dual-use utility alongside the RAT's screenshot capability.

---

## Artifact Triage Matrix

| Artifact | Relative Path | Track | Size (Bytes) | Entropy | SHA-256 | Verdict (Confidence) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `reader.pdf` | `AppData/Local/node-v22.23.1-win-x64/reader.pdf` | Track C (`webcrack` / Static) | `80,441` | `5.5877` | `305bea7b5588ac82a742f19f78e81ec8f378a3c5171fb9dce1dcea8408ddc73e` | **Malicious** (High) |
| `2026-09-11-registry-update.txt` | `2026-09-11-registry-update.txt` | Track C (Static) | `780` | `3.5742` | `3e4b6640ab9764120fd393d547a3d50b2c9bff34d65268d76b88ae9ec1858286` | **Suspicious** (High) |
| `vclimg370.bpl` | `AppData/Roaming/vclimg370.bpl` | Track A (`pyghidra-mcp`) | `20,992` | `5.2168` | `93194b3fe4a2fc7abbd31f025f19340134b3d1e59c3988f5d27914c744c8e95c` | **Suspicious** (High) |
| `screenCapture_1.3.2.exe` | `AppData/Local/Temp/screenCapture/screenCapture_1.3.2.exe` | Track B (`monodis`) | `12,800` | `4.6917` | `b2e83d9424bbe808427f9a925ecab0a9e4ed6dc5ec9ab1290ef33b92c9fe6f8d` | **Benign** (High) |
| `node.exe` *(context)* | `AppData/Local/node-v22.23.1-win-x64/node.exe` | Hash-Only (`>15 MB` runtime) | `86,989,128` | — | — | **Runtime Host** (Excluded from deep triage) |

*(Note: `reader copy.pdf` in `node-v22.23.1-win-x64/` matched `reader.pdf` at `80,441` bytes with the same `.pdf`-to-JavaScript MIME mismatch and was deduplicated from separate triage. Standard Node.js helper scripts—`corepack.cmd`, `npx.cmd`, `install_tools.bat`, `npx.ps1`, `npm.cmd`, and `npm.ps1`—were deprioritized to `Low` during discovery.)*

---

## Kill-Chain & Technical Analysis

### 1. Persistence & Execution Anchor (`2026-09-11-registry-update.txt`)
The `780`-byte UTF-16 little-endian registry export records an autorun key modified on `9/11/2026 - 8:07 PM`:

```text
Key Name:        HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run
Class Name:      <NO CLASS>
Last Write Time: 9/11/2026 - 8:07 PM
Value 0
  Name:          Microsoft
  Type:          REG_SZ
  Data:          "C:\Users\[info removed]\AppData\Local\node-v22.23.1-win-x64\node.exe" "C:\Users\[info removed]\AppData\Local\node-v22.23.1-win-x64\reader.pdf"
```

By disguising the Run key value name as `Microsoft` and invoking a portable user-space `node.exe` binary against a `.pdf`-named script, the threat actor achieves silent logon persistence without requiring administrative privileges or triggering standard `.js`/`.vbs` file-association alerts.

### 2. Stage-1 Masqueraded JavaScript RAT (`reader.pdf`)
File-magic profiling flagged an immediate extension/MIME mismatch: `reader.pdf` (`80,441` bytes, entropy `5.5877`) is ASCII JavaScript source packed onto a single heavily obfuscated, string-array-encoded line. After local deobfuscation with `webcrack`, static analysis confirmed full RAT and staging functionality:

* **Randomized HTTP C2 Beaconing:** Implements randomized network beaconing over HTTP using dynamic cookies and path elements across a hardcoded array of 9 C2 domains and 3 IPv4 addresses.
* **Payload Staging & Proxy Execution:** Drops executables, configuration files, and text artifacts into randomized subdirectories under `%LOCALAPPDATA%` and `%APPDATA%`, then executes dropped payloads via `C:\Windows\System32\rundll32.exe`.
* **Self-Reinforcing Persistence:** Contains `reg add` logic targeting `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`.
* **Host Discovery & Surveillance:** Enumerates system information, running processes, services, drives, and ARP neighbors, captures desktop screenshots, and exfiltrates PNG image data.
* **Evasion & Privilege Checks:** Includes privilege checking alongside anti-analysis and evasion routines.

### 3. Suspected Native Loader Library (`vclimg370.bpl`)
Located in `AppData\Roaming\vclimg370.bpl`, this `20,992`-byte PE32+ x86-64 DLL (12 sections, stripped to an external PDB, entropy `5.2168`) carries a `GCC (GNU) 13-win32` compiler tag and exposes routine DLL interfaces (`DllRegisterServer`, `tls_callback`, and ordinal stubs). Static analysis via `pyghidra-mcp` surfaced classic loader indicators:

* **Direct Memory & Dynamic-Loading Imports:** Imports `VirtualProtect`, `VirtualQuery`, `CreateFileA`, `DeleteFileA`, `GetProcAddress`, and `LoadLibraryA`, with decompilation showing explicit use of `VirtualProtect` and `VirtualQuery` for memory-section manipulation alongside TLS callback handling.
* **Dynamic API Resolution Evidence:** The string table explicitly references WinHTTP APIs (`WinHttpOpen`, `WinHttpSendRequest`, `winhttp.dll`), cryptography APIs (`BCryptDecrypt`, `bcrypt.dll`), and memory-execution APIs (`CreateThread`, `VirtualAlloc`) with no corresponding direct import table entries, indicating runtime API resolution.
* **Custom Client Markers:** Contains `"Mozilla/5.0"` (consistent with HTTP client logic) and the unique identifier string `SUOMI_AGENT`.

### 4. Benign / Dual-Use Validation (`screenCapture_1.3.2.exe`)
Staged inside `AppData\Local\Temp\screenCapture\` alongside `screenCapture_1.3.2.bat` (`14,246` bytes), `screenCapture_1.3.2.exe` (`12,800` bytes, entropy `4.6917`) is a 3-section PE32 Mono/.NET console assembly. Inspection via `monodis` confirmed it is a clean `.NET` screen-capture utility calling `gdi32.dll`, `user32.dll`, and `Shcore.dll` via P/Invoke strictly for image acquisition and saving. No encoded blobs, C2/networking, process injection, persistence, cryptography, registry access, or anti-analysis routines were present. Validating this file as **Benign** prevents false-positive escalation while documenting how the adversary's JavaScript RAT (`T1113`) can pair with legitimate user-space utilities.

---

## Playbook Engineering & Triage Automation Tuning

A key outcome of this investigation was refining the repeatable `/discover.md` and `/triage.md` Cline playbooks through live benchmark testing against the `kongtuke` dataset:

* **Anomaly-First Discovery (`/discover.md`):** Re-engineered directory inventory triage to read a single `inventory.tsv` pass (`18` lines, `52.4k` tokens) with zero premature disassembly. Boilerplate Node.js helpers were demoted to `Low`, massive runtimes (`node.exe`, `86.9 MB`) were isolated as `Hash-Only`, and anomalies—MIME mismatches (`reader.pdf`), small user-space executables/BPLs (`vclimg370.bpl`, `screenCapture_1.3.2.exe`), and registry exports—automatically surfaced as `High`.
* **Automated JS Deobfuscation & Zero-Placeholder Hygiene (Track C):** Added a local `npx webcrack` + `grep -Eo` sweep rule in `triage.md` after an initial pass produced a placeholder IOC and over-defanged Windows registry backslashes. Re-running with the updated Phase 2/Phase 3 rules extracted all 12 real network IOCs cleanly while keeping host paths unbracketed.
* **Small-Loader False-Negative Guard (Track A):** An initial `pyghidra-mcp` pass misclassified `vclimg370.bpl` as `Benign (High Confidence)` by stopping at routine exports and CRT stubs despite observing `WinHTTP`, `BCrypt`, `VirtualProtect`, and `VirtualQuery`. Adding an **XREF-First & Small-Loader Benign Guard** for `< 500 KB` native binaries in `AppData`/`Temp` flipped the verdict to `Suspicious (High Confidence)` and surfaced `WinHttpOpen`, `WinHttpSendRequest`, `BCryptDecrypt`, `CreateThread`, `VirtualAlloc`, `"Mozilla/5.0"`, and `SUOMI_AGENT`.
* **Deterministic Entropy Calculation:** Replaced ad-hoc entropy checks in Phase 1 with a standardized Python one-liner after a reporting pass emitted `Entropy: 0.0000` on `reader.pdf`.

---

## Consolidated Indicators of Compromise (Defanged)

### Network Indicators (Observed in `reader.pdf`)
| Type | Defanged Indicator | Context |
| :--- | :--- | :--- |
| Domain | `gets.bert-hits[.]com` | Hardcoded C2 array (`reader.pdf`) |
| Domain | `www.bert-hits[.]com` | Hardcoded C2 array (`reader.pdf`) |
| Domain | `second.bert-hits[.]com` | Hardcoded C2 array (`reader.pdf`) |
| Domain | `stream.fif-lost[.]com` | Hardcoded C2 array (`reader.pdf`) |
| Domain | `hyko.fif-lost[.]com` | Hardcoded C2 array (`reader.pdf`) |
| Domain | `know.mom-nower[.]com` | Hardcoded C2 array (`reader.pdf`) |
| Domain | `now.comonto-rsr[.]com` | Hardcoded C2 array (`reader.pdf`) |
| Domain | `firt.comonto-rsr[.]com` | Hardcoded C2 array (`reader.pdf`) |
| Domain | `start.comonto-rsr[.]com` | Hardcoded C2 array (`reader.pdf`) |
| IPv4 | `146[.]70[.]139[.]165` | Hardcoded C2 array (`reader.pdf`) |
| IPv4 | `86[.]106[.]187[.]134` | Hardcoded C2 array (`reader.pdf`) |
| IPv4 | `62[.]3[.]53[.]87` | Hardcoded C2 array (`reader.pdf`) |

### Host, Persistence, String & File Hash Indicators
| Type | Indicator | Context |
| :--- | :--- | :--- |
| Registry Key | `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Microsoft` | Autorun persistence launching portable `node.exe` + `reader.pdf` |
| File Path | `C:\Users\[user]\AppData\Local\node-v22.23.1-win-x64\reader.pdf` | Masqueraded JS payload executed by `node.exe` |
| File Path | `%LOCALAPPDATA%\[random]\[random](.exe/.conf/.txt)` | Dropped payload/config staging path (`reader.pdf`) |
| File Path | `%APPDATA%\[random]\[random](.exe/.conf/.txt)` | Dropped payload/config staging path (`reader.pdf`) |
| LOLBin | `C:\Windows\System32\rundll32.exe` | Proxy execution of dropped artifacts (`reader.pdf`) |
| String Artifact | `SUOMI_AGENT` | Custom identifier string inside `vclimg370.bpl` |
| SHA-256 / MD5 | `305bea7b5588ac82a742f19f78e81ec8f378a3c5171fb9dce1dcea8408ddc73e` / `693a2ea627f6fa859901f6564a21abc9` | `reader.pdf` (Malicious JS RAT) |
| SHA-256 / MD5 | `93194b3fe4a2fc7abbd31f025f19340134b3d1e59c3988f5d27914c744c8e95c` / `72e0a792933f62b3a778051aebcb7655` | `vclimg370.bpl` (Suspicious x64 loader library) |
| SHA-256 / MD5 | `3e4b6640ab9764120fd393d547a3d50b2c9bff34d65268d76b88ae9ec1858286` / `42decdc2b8f6e11e1ae703f813130792` | `2026-09-11-registry-update.txt` (Registry persistence export) |

---

## Consolidated MITRE ATT&CK Mapping

| Technique ID | Technique Name | Artifact(s) | Observed Evidence |
| :--- | :--- | :--- | :--- |
| `T1547.001` | Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder | `2026-09-11-registry-update.txt`, `reader.pdf` | `REG_SZ` value `Microsoft` under `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` invoking portable `node.exe` with `reader.pdf`, reinforced by `reg add` logic in JS. |
| `T1036.005` | Masquerading: Match Legitimate Name or Location | `reader.pdf`, `2026-09-11-registry-update.txt` | JavaScript payload named `reader.pdf` to masquerade as a PDF document, paired with a Run key named `Microsoft`. |
| `T1059.007` | Command and Scripting Interpreter: JavaScript | `reader.pdf` | Execution of an `80,441`-byte obfuscated JavaScript payload via portable `node.exe`. |
| `T1027` | Obfuscated Files or Information | `reader.pdf` | Single-line, string-array obfuscated JavaScript concealing C2 endpoints and staging routines. |
| `T1071.001` | Application Layer Protocol: Web Protocols | `reader.pdf` | Randomized HTTP C2 beaconing with dynamic cookies and URL paths to 9 domains and 3 IPv4s. |
| `T1105` | Ingress Tool Transfer | `reader.pdf` | Drops executables, configuration files, and text artifacts into `%APPDATA%` and `%LOCALAPPDATA%`. |
| `T1218.011` | System Binary Proxy Execution: Rundll32 | `reader.pdf` | Proxies execution of dropped payloads through `C:\Windows\System32\rundll32.exe`. |
| `T1106` | Native API | `vclimg370.bpl` | Imports `LoadLibraryA`/`GetProcAddress` with string references to `CreateThread`, `VirtualAlloc`, `WinHttpOpen`, `WinHttpSendRequest`, and `BCryptDecrypt`. |
| `T1055.012` | Process Injection: Process Hollowing / Memory-Section Manipulation | `vclimg370.bpl` | Explicit `VirtualProtect` and `VirtualQuery` memory-section manipulation routines observed in decompilation. |
| `T1005` | Data from Local System | `reader.pdf` | Enumerates system information, processes, services, drives, and ARP neighbors. |
| `T1113` | Screen Capture | `reader.pdf` | Captures desktop screenshots and exfiltrates PNG data. |

---

## Containment, Detection & Recommended Follow-Up

1. **Host Containment & Persistence Eradication:** Remove the `Microsoft` value under `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`, quarantine `AppData\Local\node-v22.23.1-win-x64\` (including `reader.pdf` and `reader copy.pdf`), quarantine `AppData\Roaming\vclimg370.bpl`, and sweep `%APPDATA%` and `%LOCALAPPDATA%` for randomized subdirectories containing `.exe`, `.conf`, or `.txt` drops.
2. **Network Blocking & Retrospective Hunting:** Block all 9 C2 domains (`*.bert-hits[.]com`, `*.fif-lost[.]com`, `*.mom-nower[.]com`, `*.comonto-rsr[.]com`) and 3 IPv4 addresses (`146[.]70[.]139[.]165`, `86[.]106[.]187[.]134`, `62[.]3[.]53[.]87`) at egress proxies/firewalls, and hunt historical DNS and HTTP logs for matching lookups or beacons.
3. **SIEM / EDR Detection Opportunities:**
   * Alert on `node.exe` executing out of `%LOCALAPPDATA%` or `%APPDATA%` with non-`.js` arguments (such as `.pdf` files).
   * Alert on `HKCU\...\Run` modifications referencing portable runtimes inside `AppData`.
   * Alert on `rundll32.exe` loading `.dll` or `.bpl` binaries from user-writable `AppData` directories.
4. **Optional Deep-Dive Follow-Ups:** Detonate `vclimg370.bpl` inside an isolated sandbox (with DLL loading via `DllRegisterServer` / TLS callback monitoring) to capture its runtime C2 endpoints and decrypted payload, and review remaining medium-priority staging files (`screenCapture_1.3.2.bat`, `bat.txt`, `compatibility.ini`, and `precache.db`) for additional timeline context.

---

## Supporting Artifacts

* **Discovery & Triage Reports:**
  * [Discovery Inventory Report](./reports/discovery_report.md)
  * [`reader.pdf` Triage Report](./reports/reader.pdf_triage_report.md)
  * [`vclimg370.bpl` Triage Report](./reports/vclimg370.bpl_triage_report.md)
  * [`screenCapture_1.3.2.exe` Triage Report](./reports/screenCapture_1.3.2_triage_report.md)
  * [`2026-09-11-registry-update.txt` Triage Report](./reports/2026-09-11-registry-update_triage_report.md)
* **Automation Playbooks:**
  * [`discover.md`](./playbooks/discover.md)
  * [`triage.md`](./playbooks/triage.md)
