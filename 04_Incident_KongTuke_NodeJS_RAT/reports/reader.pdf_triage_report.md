## Triage Report: `reader.pdf`

* **Verdict:** Malicious
* **Confidence:** High
* **Routing Track:** Track C (Static Inspection)
* **File Type & Size:** JavaScript source (ASCII text, with very long lines, no line terminators) (80441 bytes) | **Entropy:** 0.0000
* **SHA256:** 305bea7b5588ac82a742f19f78e81ec8f378a3c5171fb9dce1dcea8408ddc73e
* **MD5:** 693a2ea627f6fa859901f6564a21abc9

### Key Findings
* The file masquerades as a PDF, but is actually heavily obfuscated JavaScript highly indicative of malicious intent.
* Implements randomized network beaconing to hardcoded C2 domains and IPs over HTTP with dynamic cookies and path elements:
    * Domains: gets.bert-hits[.]com, www.bert-hits[.]com, second.bert-hits[.]com, stream.fif-lost[.]com, hyko.fif-lost[.]com, know.mom-nower[.]com, now.comonto-rsr[.]com, firt.comonto-rsr[.]com, start.comonto-rsr[.]com
    * IPs: 146[.]70[.]139[.]165, 86[.]106[.]87[.]134, 62[.]3[.]53[.]87
* Can execute PowerShell and CMD shell commands, including extracting system info, enumerating processes, services, drives, ARP, and domain via CIM and net session checks (`Get-CimInstance`, `systeminfo`, `tasklist`, `Get-Service`, `Get-PSDrive`, `Get-NetNeighbor`), with output exfiltration.
* Achieves persistence via Windows registry: adds itself to `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`.
* Writes and executes dropped artifacts (executables, configs, text files) in the user's AppData/LocalAppData directories and invokes via `process.execPath`, `rundll32.exe`.
* Can take desktop screenshots and exfiltrate (PNG format; auto-installs screenshot-desktop module if missing).
* Contains anti-analysis, randomization of execution delays, and custom error handling to evade detection.
* Direct evidence of C2 network activity, host-based persistence, artifact writing/execution, privilege check for SYSTEM/ADMIN/USER.

### IOCs (Defanged)
| Type | Indicator | Context |
| :--- | :--- | :--- |
| Domain | gets.bert-hits[.]com | Hardcoded C2 array |
| Domain | www.bert-hits[.]com | Hardcoded C2 array |
| Domain | second.bert-hits[.]com | Hardcoded C2 array |
| Domain | stream.fif-lost[.]com | Hardcoded C2 array |
| Domain | hyko.fif-lost[.]com | Hardcoded C2 array |
| Domain | know.mom-nower[.]com | Hardcoded C2 array |
| Domain | now.comonto-rsr[.]com | Hardcoded C2 array |
| Domain | firt.comonto-rsr[.]com | Hardcoded C2 array |
| Domain | start.comonto-rsr[.]com | Hardcoded C2 array |
| IPv4 | 146[.]70[.]139[.]165 | Hardcoded C2 array |
| IPv4 | 86[.]106[.]87[.]134 | Hardcoded C2 array |
| IPv4 | 62[.]3[.]53[.]87 | Hardcoded C2 array |
| Registry Key | HKCU\Software\Microsoft\Windows\CurrentVersion\Run | Persistence via `reg add` |
| Path | %LOCALAPPDATA%\[random]\[random](.exe/.conf/.txt) | Dropped artifacts |
| Path | %APPDATA%\[random]\[random](.exe/.conf/.txt) | Dropped artifacts |
| Hash | 305bea7b5588ac82a742f19f78e81ec8f378a3c5171fb9dce1dcea8408ddc73e | Sample file |

### MITRE ATT&CK Mapping
| Technique ID | Technique Name | Evidence |
| :--- | :--- | :--- |
| T1036.005 | Masquerading: Match legitimate name or location | Named "reader.pdf" (masquerades as PDF) |
| T1071.001 | Application Layer Protocol: Web Protocols | Beaconing to multiple C2 domains/IPs over HTTP |
| T1027 | Obfuscated Files or Information | Heavy string-array, hex, control-flow obfuscation |
| T1059.001 | Command and Scripting Interpreter: PowerShell | PowerShell/command execution for system info/capability checks |
| T1105 | Ingress Tool Transfer | Drops executables/config/text files in AppData/LocalAppData folders |
| T1218.011 | Signed Binary Proxy Execution: Rundll32 | Executes dropped artifacts via rundll32.exe |
| T1112 | Modify Registry | Writes persistence key to HKCU\Software\Microsoft\Windows\CurrentVersion\Run |
| T1005 | Data from Local System | Enumerates system info, processes, services, drives, ARP neighbors |
| T1113 | Screen Capture | Takes desktop screenshots, exfiltrates PNG data |
| T1562.001 | Impair Defenses: Disable or Modify System Firewall | Checks for privilege, evidence of anti-analysis, evasion code |

### Recommended Next Step
* Immediately quarantine and remove `reader.pdf`, scan AppData and LocalAppData directories for dropped artifacts (exe/conf/txt), block C2 domains/IPs in network firewall, and review registry keys for persistence traces.