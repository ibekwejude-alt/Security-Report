# Malware Triage Scorecard — `case_39e1596fe090c3a71508d15f65b5d486ca980a3e2417e29403ef3b24a51ad9dc`

- **Case ID:** `case_39e1596fe090c3a71508d15f65b5d486ca980a3e2417e29403ef3b24a51ad9dc`
- **Triage Date:** `2026-12-29`
- **Analyst:** Jude Ibekwe
- **Classification:** Two-Stage Clang/LLD OLLVM-Obfuscated Loader (`Anezea.exe` masquerade) & `explorer.exe`-Injected Reconnaissance/C2 Implant (`100da000.dll`)

---

## 1. Identity

| Attribute | Stage 1 (On-Disk Loader) | Stage 2 (Unpacked RAM Dump in `explorer.exe`) |
|---|---|---|
| **Artifact Path** | `01_static/39e1596fe090c3a71508d15f65b5d486ca980a3e2417e29403ef3b24a51ad9dc.exe` | `02_sandbox_raw/dumps/process_1840/100da000.dll` (carved from `100d0000.shc` at `+0xa000`) |
| **SHA-256** | `39e1596fe090c3a71508d15f65b5d486ca980a3e2417e29403ef3b24a51ad9dc` | `889e5ba597e8e25d0cb9bffc821ed18c01a17c346d51f10e749f1744bf5871bf` |
| **MD5** | `154faaae4fdf35f41b761e989ef9be3b` | `d016404e4abea310fe375b37128cfee8` |
| **Imphash** | `66abc3caa773ada58d848facdc848c02` | `581c860082480441dbaa40200670fbe0` |
| **File Type / Size** | PE32+ GUI executable (`x86-64`), 7 sections, `1,021,440` bytes | PE32+ DLL (`x86-64`), 8 sections, `894,004` bytes, 0 exports (`DllMain` only) |
| **Authenticode** | Unsigned (`pe.number_of_signatures == 0`) | Unsigned (`pe.number_of_signatures == 0`) |
| **Compile Timestamp** | `1796951726` (`2026-12-11 01:15:26 UTC`) — **Not timestomped** relative to detonation (`2026-12-28`) | `1798335091` (`2026-12-27 01:31:31 UTC`) — **Not timestomped** (built 1 day prior to detonation; wrapped inside older Stage 1 stub) |
| **Compiler / Linker** | Clang/LLVM + LLD (`Linker 14.0`, absent Rich Header, RSDS GUID bytes `4C 4C 44 20 50 44 42 2E` = `"LLD PDB."` at raw offset `0x93b08`) | Clang/LLVM + LLD (`Linker 14.0`, absent Rich Header, custom `.fptable` and `_RDATA` sections) |
| **PDB Path** | `anezea.pdb` (raw offset `0x93b14`, Age `1`) | Stripped / absent |
| **VersionInfo / Masquerade** | `CompanyName: Anezea Solutions Inc.`, `ProductName/FileDescription/InternalName: Anezea`, `OriginalFilename: Anezea.exe`, `FileVersion/ProductVersion: 6.18.0.80` | None |

- **Packer / Obfuscator:** Custom **Clang/LLVM + OLLVM-style control-flow flattening & indirect jump-table obfuscator** shared across both stages:
  - Stage 1 encodes the Stage 2 payload across **1,380** URL-safe Base64-like chunks (`393,480` B) in `.rdata` (`453,120` B, entropy `6.313`) and **1,343** chunks (`392,326` B) indexed by a 12-byte `(id, len, off)` table in `.data` (`402,944` B, entropy `6.124`), totaling `785,806` B of encoded payload data (`03_parsed_intel/summary.txt` L3–L14; `04_decompiled/inspect_stage1_and_stage2.py`).
  - Stage 1 `.text` (`146,944` B) contains `817` `cmov` instructions, `27` OLLVM indirect jump-table dispatches (`movsxd rX, dword ptr [...]; add rX, base; jmp rX`), `70` TLS-slot lookups (`gs:[0x58]`), and `20` lazy-API sentinel checks (`04_decompiled/inspect_stage1_winmain.py`).
  - Stage 2 `.text` (`720,896` B) intensifies the exact same engine: `4,396` `cmov` instructions, `415` OLLVM indirect jump-table dispatches, `364` `gs:[0x58]` TLS-slot lookups, and `98` lazy-API sentinel checks (`04_decompiled/inspect_code.py`; `04_decompiled/inspect_stage1_winmain.py`).
- **Embedded Resources (Stage 1):** `.rsrc` (`9,216` B, entropy `7.379`) holds 4 PNG icons (`RT_ICON` IDs 1–4, PNG header `89504e47...`, entropy `7.345–7.693`), `RT_GROUP_ICON`, `RT_VERSION`, and `RT_MANIFEST` (`<assemblyIdentity name="Anezea.App" ... version="6.18.0.80"/>`). The high `.rsrc` entropy is caused by compressed PNG icons, not an encrypted payload (`04_decompiled/analyze_static.py`; `04_decompiled/static_exe_strings.txt` L62–L86).
- **Family Attribution:** **Anezea-masqueraded OLLVM Loader / Explorer-Injected Recon & C2 Implant** (conservative attribution: no definitive public-family marker string is present; the masqueraded brand `Anezea` / `anezea.pdb` identifies this loader build cluster, while the Clang/LLD + OLLVM indirect-branch + salted-FNV1a + decoy-string-table + `explorer.exe` injection + WinHTTP exponential-backoff architecture defines the family).
- **Evidence Citations:** `03_parsed_intel/summary.txt` L3–L36; `03_parsed_intel/static_strings.txt` L28–L31; `02_sandbox_raw/dumps/process_1840/scan_report.json` L2–L52; `02_sandbox_raw/dumps/process_1840/dump_report.json` L10–L35; `04_decompiled/static_exe_strings.txt` L64; `04_decompiled/analyze_static.py`.

---

## 2. Evasion

### Dynamically Observed (Sandbox Telemetry & Memory Dumps)
- **Process Injection into `explorer.exe` & Clean Loader Self-Exit (T1055):**
  - `39e1596f...exe` (PID `7584`) launched at `11:27:21.156` (`02_sandbox_raw/procmon.csv` L115729), reflectively injected Stage 2 (`100da000.dll`) into `C:\Windows\explorer.exe` (PID `1840`) inside RWX `MEM_PRIVATE` memory (`0x100d0000`, size `0xe2000`, protection `0x40`, PE base `+0xa000` -> `0x100da000`, `02_sandbox_raw/dumps/process_1840/scan_report.json` L33–L52), created remote thread TID `6580` at `11:27:21.352` (`procmon.csv` L122370) which spawned worker thread TID `5400` (`L122760`) and exited (`L122775`), and then exited cleanly with Exit Status `0` at `L123117` (~220 ms after start) with zero sockets of its own (`03_parsed_intel/summary.txt` L60).
- **Pre-`WinMain` TLS Callback Initialization (T1055 / T1027):**
  - Stage 1 registers TLS callback `0x140015d00` (RVA `0x15d00`) which executes on `DLL_PROCESS_ATTACH` (`1`) and `DLL_THREAD_ATTACH` (`2`) to invoke `0xdd70` and initialize per-thread obfuscation/decryption state in `gs:[0x58]` before `WinMain` (`0xfe73`) runs (`04_decompiled/inspect_stage1_winmain.py`).
- **Dynamic API Resolution & Salted API Hashing (T1027.007 / T1106):**
  - Stage 1 imports only 4 benign-looking DLLs (`kernel32.dll`, `user32.dll`, `api-ms-win-core-synch-l1-2-0.dll`, `ntdll.dll`) with zero network or process-injection imports in its static IAT (`03_parsed_intel/summary.txt` L14; `04_decompiled/inspect_stage1_and_stage2.py`).
  - Stage 2 lazily resolves APIs at runtime using **salted FNV-1a 64-bit** (`0xcbf29ce484222325 ^ seed`, prime `0x100000001b3`, observed at RVA `0x34365–0x3437d`) and caches function pointers in `.data` (`0xd3b60–0xd4040`, `42` resolved pointers + `28` unresolved `0xFFFFFFFFFFFFFFFF` sentinels; `02_sandbox_raw/dumps/process_1840/100da000.dll.imports.txt` L120–L179; `04_decompiled/analyze_hashes_and_c2.py`).
- **Anti-Signature Decoy String Stuffing (T1027):**
  - Stage 2 `.rdata` contains **69** concatenated junk strings mixing random English word sequences, Clang/Chromium/Node.js error messages, fake Windows file paths (`C:\ProgramData\TablePlus\iwiouttangly.cfg`, `C:\Program Files (x86)\gratify\mcgootchoiasp`, `C:\Program Files\pronouncement\iouhlaags`, `C:\Program Files (x86)\artist\schlaorgiapt.dat`, `C:\Program Files (x86)\Common Files\fryiendantuiably.txt`), and 20-char URL-safe Base64 suffixes; real strings (`swieupieuv` at `.rdata+0x23de`, `ntdll.dll` at `.rdata+0x29b4`) are sliced directly out of adjacent offsets (`04_decompiled/ram_dll_strings.txt` L90–L127; `04_decompiled/inspect_stage1_and_stage2.py`).
- **VM / Hardware Reconnaissance Executed in `explorer.exe` (T1497.001):**
  - Post-injection, PID `1840` queried SMBIOS firmware (`GetSystemFirmwareTable` at RVA `0x5eed9`), WMI restrictions (`procmon.csv` L122846), PCI devices (`HKLM\System\CurrentControlSet\Enum\PCI` -> `VEN_15AD&DEV_0405` VMware SVGA, `L122995–L123001`), display adapters (`EnumDisplayDevicesW` -> `HKLM\Hardware\DeviceMap\VIDEO`, `L123088–L123357`), RAM (`GlobalMemoryStatusEx`), and locale (`GetUserDefaultLocaleName` / `LCIDToLocaleName`). The implant did **not** abort on the VMware VM — it proceeded to beacon to C2.

### Static Evasion Indicators (`[Static Capability — Unexecuted in Sandbox]`)
- **Anti-Sandbox Hardware/Process Checks `[Static Capability — Unexecuted in Sandbox]`:** Stage 1 statically imports `kernel32.dll!GetPhysicallyInstalledSystemMemory` and `kernel32.dll!GetProcessHandleCount` (`04_decompiled/inspect_stage1_and_stage2.py`).
- **Anti-Debug & Timing Checks `[Static Capability — Unexecuted in Sandbox]`:** Both stages import `kernel32.dll!IsDebuggerPresent` (also referenced by CRT; `03_parsed_intel/static_strings.txt` L14, L25, L88); Stage 2 `.text` contains `3` `RDTSC` timing instructions (RVAs `0x2012e`, `0x35451`, `0x632dd`) and `10` `CPUID` instructions (`04_decompiled/inspect_code.py`).
- **AMSI / ETW / EventLog Tampering:** None observed dynamically or in static imports/strings.

### False-Positive Evasion Disambiguation
- **CIS Locale Strings (`kk-kz`, `be-by`, `ru-ru`, `uk-ua`, `kk-KZ`, `be-BY`, `ru-RU`, `uk-UA`):** Flagged in `03_parsed_intel/static_strings.txt` L15–L22 & L80–L87 as geo-fencing indicators. Static inspection confirms these UTF-16LE strings reside verbatim inside the **statically linked MSVC UCRT (`libucrt`) locale table** alongside `en-nz`, `mi-nz`, `ar-dz`, `cs-cz`, `January`, `February`, etc. (`04_decompiled/deep_reverse.py` W21–W120). While Stage 2 *does* dynamically resolve `GetUserDefaultLocaleName` (RVA `0x49bd4`) and `LCIDToLocaleName` (RVA `0x4682c`) for locale telemetry/checks, the raw UTF-16LE locale strings themselves are standard CRT artifacts, not standalone geo-fence proof.
- **Four 4,096-byte `.shc` Dumps (`7df4c88a1000.shc`–`7df4c88d1000.shc`):** Flagged by HollowsHunter in `explorer.exe` (`02_sandbox_raw/dumps/process_1840/scan_report.json` L54–L114). Capstone disassembly shows SIMD floating-point instructions (`cvtsi2ss`, `shufps`, `pshufd`, `movss`) with a single `ret` — legitimate Windows Direct2D/WARP JIT graphics routines in `explorer.exe`, not malware shellcode (`04_decompiled/deep_reverse.py`).

---

## 3. Persistence

- **Dynamically Observed (Sandbox Diffs & ProcMon):** **None observed.**
  - `02_sandbox_raw/reg_before.txt` and `02_sandbox_raw/reg_after.txt` are byte-identical (`diff` = 0 lines).
  - `02_sandbox_raw/tasks_before.txt` and `02_sandbox_raw/tasks_after.txt` are byte-identical (`diff` = 0 lines).
  - `02_sandbox_raw/persistence_diff.txt` is `0` bytes; `02_sandbox_raw/sandbox_meta.json` L7 reports `dropped_files_count: 0`.
  - No `Run`/`RunOnce` writes, scheduled tasks, startup shortcuts, services, or dropped binaries were created by PID `7584` or injected PID `1840` (`03_parsed_intel/summary.txt` L64–L69; `04_decompiled/summarize_1840_and_config.py`).
- **Static Capability:** No confirmed persistence paths, registry keys, scheduled task commands, or mutexes appear in plaintext strings.
  - **False-Positive Drop-Path Disambiguation:** `C:\ProgramData\TablePlus\iwiouttangly.cfg` (flagged in `03_parsed_intel/static_strings.txt` L61, L64, L93, L96 as a drop path/YARA anchor) is a **synthetic decoy string** inside Stage 2's anti-signature junk table (`them out kind move must have help well so need C:\ProgramData\TablePlus\iwiouttangly.cfgxBex7A3eoItAVx88SDKT` at `.rdata+0x25bc`, alongside `C:\Program Files (x86)\gratify\mcgootchoiasp` and `C:\Program Files (x86)\artist\schlaorgiapt.dat`) and was never opened or created in ProcMon (`04_decompiled/ram_dll_strings.txt` L106; `04_decompiled/trace_behavior.py`).
  - **Unresolved Post-Tasking Paths `[Static Capability — Unexecuted in Sandbox]`:** Stage 2 `.data` holds `28` unresolved `0xFFFFFFFFFFFFFFFF` API slots (`04_decompiled/inspect_stage1_and_stage2.py`), indicating persistence or follow-on installation may be conditionally tasked by the C2 after initial check-in.

---

## 4. Network / C2

### Confirmed Malicious C2 Activity (Dynamically Observed from `explorer.exe` PID `1840`)
- **C2 Domain (Defanged):** `seltehorvex[.]com` (dynamically decrypted in memory; not stored in plaintext in Stage 1 or Stage 2)
- **Protocol & Transport:** HTTPS (`TCP/443`, TLS via `schannel.dll` / `webio.dll` / `winhttp.dll`), redirected in sandbox by FakeNet to `192[.]0[.]2[.]123:443` (`02_sandbox_raw/fakenet/fakenet_err.log` L10–L35; `02_sandbox_raw/procmon.csv` L128877, L210730, L210804).
- **HTTP Request Structure (`02_sandbox_raw/fakenet/http_20261228_112725.txt`, `...112730.txt`, `...112800.txt`, `...112840.txt`):**
  ```http
  POST / HTTP/1.1
  Connection: Keep-Alive
  User-Agent: swieupieuv
  Content-Length: 1481
  Host: seltehorvex[.]com
  ```
  - **User-Agent:** `swieupieuv` — sliced directly from Stage 2 `.rdata+0x23de` (`04_decompiled/ram_dll_strings.txt` L95; referenced at RVA `0xaf828` before `WinHttpOpen` at RVA `0xaf407`/`0xaf507`/`0xaf9d7`).
  - **Payload Body:** `1,481` bytes of encrypted/compressed binary telemetry (`f0c7aa96b9c4a75070e8f298a3fd397d...`), prepared using `RtlCompressBuffer` (LZNT1), `BCrypt*` hashing, and XXTEA (`0x9e3779b9` constants in Stage 2 `.text`).
- **Exponential Backoff Beacon Schedule (`02_sandbox_raw/fakenet/fakenet_err.log`):**
  1. `11:27:25` (`L22–L35`) — initial check-in
  2. `11:27:30` (`L138–L152`) — `+5s` retry
  3. `11:27:40` (`L478–L492`) — `+10s` retry
  4. `11:28:00` (`L629–L643`) — `+20s` retry
  5. `11:28:40` (`L727–L741`) — `+40s` retry

### False-Positive IOC Disambiguation
- **`6.18.0.80` (FALSE POSITIVE IP):** Flagged by `03_parsed_intel/static_strings.txt` L11 and `03_parsed_intel/case_39e1596fe090c3a71508d15f65b5d486ca980a3e2417e29403ef3b24a51ad9dc.yar` L7 as a "dead-drop IP". Verified to be the PE `FileVersion` / `ProductVersion` and side-by-side manifest version (`version="6.18.0.80"`) of the masqueraded `Anezea.exe` binary (`04_decompiled/analyze_static.py`; `04_decompiled/static_exe_strings.txt` L64). **Do NOT block as a network IOC.**
- **Sandbox Infrastructure & OS Telemetry Noise (Benign / Lab):**
  - `192[.]0[.]2[.]123` (RFC 5737 TEST-NET-1 — FakeNet sinkhole destination IP) and `192[.]168[.]214[.]131` (sandbox VM local FakeNet DNS adapter, `fakenet_err.log` L8–L14).
  - `msedge[.]api[.]cdp[.]microsoft[.]com` (`http_20261228_112732.txt`), `watson[.]events[.]data[.]microsoft[.]com` (`http_20261228_112734.txt`–`112742.txt`), `ecs[.]office[.]com`, `g[.]live[.]com`, and `c[.]pki[.]goog` (`fakenet_err.log` L13, L17, L682) — normal Windows Edge/OneDrive/CryptoAPI background traffic unrelated to PID `7584` or injected `explorer.exe` C2.

---

## 5. Capabilities & Post-Exploitation

### Dynamically Observed (Executed in `explorer.exe` PID `1840` Prior to First C2 Beacon)
1. **Reflective Cross-Process DLL Injection (`T1055.001`):** Stage 1 unpacks and injects `100da000.dll` (`894,004` B) into `explorer.exe` (`scan_report.json` L33–L52; `procmon.csv` L122370).
2. **Comprehensive Host & Installed-Software Profiling (`T1082`, `T1518`, `T1614`):** Within `112 ms` of injection (`11:27:21.369–11:27:21.481`), Stage 2 collects:
   - **SMBIOS & Firmware:** `GetSystemFirmwareTable` (RVA `0x5eed9`; `procmon.csv` L122846).
   - **GPU & PCI Hardware:** `EnumDisplayDevicesW` (RVAs `0x460b7`, `0x4634c`), `HKLM\System\CurrentControlSet\Enum\PCI` (`L122995–L123001`), `HKLM\Hardware\DeviceMap\VIDEO` (`L123088–L123357`).
   - **Installed Software Inventory:** Enumerates all subkeys/values under `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall` (`504` ops, `L123504`), `HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall` (`548` ops, `L125892`), and `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall` (`31` ops, `L127515`) via `RegOpenKeyExW` / `RegEnumKeyExW` / `RegQueryValueExW` (`100da000.dll.imports.txt` L142–L171).
   - **OS, Memory, Display, Locale & Volume HWID:** `RtlGetVersion`, `GlobalMemoryStatusEx`, `SetProcessDPIAware`, `GetSystemMetrics`, `GetEnvironmentVariableW`, `GetUserDefaultLocaleName`, `LCIDToLocaleName`, `GetVolumeInformationW` on `C:\` (`procmon.csv` L127580; `100da000.dll.imports.txt` L120–L171).
3. **Compressed & Encrypted Telemetry Exfiltration (`T1560.002`, `T1041`, `T1071.001`):** Compresses host profile via `ntdll!RtlCompressBuffer` / `RtlGetCompressionWorkSpaceSize` (RVAs `0x7db1b`, `0x7dbc5`), hashes via `bcrypt!BCrypt*`, and exfiltrates via `WinHttp*` HTTPS `POST /` to `seltehorvex[.]com`.

### Static Capabilities (`[Static Capability — Unexecuted in Sandbox]`)
- **Active Window / Display Inspection `[Static Capability — Unexecuted in Sandbox]`:** Stage 1 imports `user32.dll!GetForegroundWindow`, `GetActiveWindow`, `GetWindowRect`, `GetDpiForSystem`, `GetSysColor`, `SystemParametersInfoW` (`03_parsed_intel/summary.txt` L85; `04_decompiled/inspect_stage1_and_stage2.py`).
- **C2 Response Parsing & Follow-On Tasking / Loader Execution `[Static Capability — Unexecuted in Sandbox]`:** Stage 2 resolves `WinHttpQueryHeaders` (`0x879e7`, `0x87b0f`, `0x8a367`) and `WinHttpReadData` (`0x88533`, `0x89bac`, `0x8a69b`, `0x8ab8e`) to read C2 tasking responses, and retains **`28` unresolved `0xFFFFFFFFFFFFFFFF` API slots** in `.data` (`04_decompiled/inspect_stage1_and_stage2.py`) representing unexecuted post-check-in branches that require a valid authenticated C2 response (not provided by FakeNet).
- **HVNC / Keylogging / Credential Theft / Clipper / LPE:** None observed dynamically (`clipboard_hijacks: 0`, zero browser/wallet/DPAPI credential file reads in `procmon.csv`) and no plaintext stealer/HVNC/clipper/LPE APIs were resolved prior to C2 tasking.

---

## 6. Detection & MITRE ATT&CK

### MITRE ATT&CK Mapping
| Tactic | Technique ID | Technique Name | Evidence |
|---|---|---|---|
| Defense Evasion | `T1036.005` | Masquerading: Match Legitimate Name or Location / VersionInfo | Fake `"Anezea Solutions Inc."` / `Anezea.exe` (`6.18.0.80`) metadata (`static_exe_strings.txt` L64) |
| Defense Evasion | `T1027.002` | Obfuscated Files or Information: Software Packing | Stage 2 DLL encoded across `2,723` Base64-like chunks in `.rdata`/`.data` (`inspect_stage1_and_stage2.py`) |
| Defense Evasion | `T1027.007` | Dynamic API Resolution | Salted FNV-1a 64-bit lazy API resolver with `-1` sentinels (`100da000.dll` RVA `0x34365`) |
| Defense Evasion | `T1027.009` | Embedded Payloads | OLLVM indirect jump tables (`415`x) + TLS `gs:[0x58]` state permutation + `69` decoy strings (`inspect_stage1_winmain.py`) |
| Defense Evasion / PrivEsc | `T1055.001` | Process Injection: Dynamic-link Library Injection | Reflective injection of `100da000.dll` into `explorer.exe` PID `1840` RWX `MEM_PRIVATE` (`scan_report.json` L33–L52) |
| Defense Evasion | `T1497.001` | Virtualization/Sandbox Evasion: System Checks | SMBIOS (`GetSystemFirmwareTable`), PCI/GPU enum, `GetPhysicallyInstalledSystemMemory` (`[Static Capability — Unexecuted in Sandbox]`) |
| Discovery | `T1082` | System Information Discovery | `RtlGetVersion`, `GlobalMemoryStatusEx`, `EnumDisplayDevicesW`, `GetVolumeInformationW`, `GetSystemMetrics` (`100da000.dll.imports.txt` L120–L171) |
| Discovery | `T1518` | Software Discovery | Enumeration of `HKLM`, `WOW6432Node`, and `HKCU` `Uninstall` registry keys (`procmon.csv` L123504, L125892, L127515) |
| Discovery | `T1614` | System Location Discovery | `GetUserDefaultLocaleName` / `LCIDToLocaleName` (`100da000.dll.imports.txt` L121, L141) |
| Collection | `T1560.002` | Archive Collected Data: Archive via Library | `ntdll!RtlCompressBuffer` LZNT1 telemetry compression (`100da000.dll.imports.txt` L144, L153) |
| Command & Control | `T1071.001` | Application Layer Protocol: Web Protocols | WinHTTP HTTPS `POST /` to `seltehorvex[.]com` with custom `User-Agent: swieupieuv` (`fakenet_err.log` L22–L35) |
| Command & Control | `T1573.001` | Encrypted Channel: Symmetric Cryptography | `1,481`-byte encrypted binary HTTP POST body (`http_20261228_112725.txt`) + XXTEA constants (`0x9e3779b9`) |

### Hunting & Sigma Detection Notes
- **Endpoint / EDR (Sysmon Event ID 8 + 7 + 3):** Alert on unsigned processes with `<= 5` imported DLLs creating a remote thread (`CreateRemoteThread`) in `explorer.exe`, followed within 1 second by `explorer.exe` loading `webio.dll`/`schannel.dll`, enumerating `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall` + `WOW6432Node\...\Uninstall`, and initiating outbound HTTPS (`TCP/443`) connections.
- **Memory Scanning (PE-sieve / HollowsHunter):** Hunt for unbacked RWX `MEM_PRIVATE` regions inside `explorer.exe` containing an x64 PE DLL with `.fptable` and `_RDATA` sections and zero exports.
- **Network / Proxy:** Block and alert on DNS/TLS SNI `seltehorvex[.]com` and anomalous short random lowercase `User-Agent` strings (`^[a-z]{8,12}$`, e.g., `swieupieuv`) issuing `POST /` with binary bodies on an exact `5s -> 10s -> 20s -> 40s` exponential backoff cadence.

### YARA Rule Summary
- **Rule File:** `anezea_ollvm_loader.yar` (in this case directory)
- **Design:** Family-level dual-stage YARA rule targeting the **Clang/LLD + OLLVM indirect-branch + `gs:[0x58]` TLS-state + lazy `-1`-sentinel API resolver** architecture across both Stage 1 on-disk loaders (`01_static/39e1596f...exe`) and Stage 2 unpacked DLL implants (`100da000.dll`), using fast `uint16(0) == 0x5A4D` gating before `pe` module checks and tiered `condition` logic (no `all of them` overfitting to build-specific strings like `Anezea` or `seltehorvex[.]com`).
- **Verification Status:** Verified against `01_static/*` (positive match), unpacked Stage 2 RAM dump `100da000.dll` (positive match), and `benign_corpus/` (`0` false positives).
