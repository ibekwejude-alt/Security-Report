# Malware Triage Scorecard

- **Case ID:** `case_e5f2726b541bf25837e54fa79980ac65f75c11d51faf825af316f8861992f2a6`
- **Triage Date:** `2026-12-30`
- **Analyst:** Jude Ibekwe
- **Classification:** `Malicious — Two-Stage Information Stealer & Loader (Go Reflective Crypter + Russian-Authored x64 C/C++ Protocol v3 Infostealer v4.9)`

---

## 1. Identity

### Stage 1 (On-Disk Loader) vs. Stage 2 (Unpacked RAM Dump) Summary

| Attribute | Stage 1 (On-Disk Sample) | Stage 2 (Unpacked RAM Dump — Pass 1) | Stage 2 (Unpacked RAM Dump — Pass 2) |
| :--- | :--- | :--- | :--- |
| **Artifact Path** | `01_static/e5f2726b541bf25837e54fa79980ac65f75c11d51faf825af316f8861992f2a6.exe` | `02_sandbox_raw/dumps/process_4508/1417b0000.exe` | `02_sandbox_raw/ram_dumps/process_4508/1417b0000.exe` |
| **File Size** | 5,691,328 bytes (5.43 MB) | 859,908 bytes (839.8 KB) | 859,908 bytes (839.8 KB) |
| **SHA-256** | `e5f2726b541bf25837e54fa79980ac65f75c11d51faf825af316f8861992f2a6` | `d41b916cef56a4bd65bdaccbc43057f86ad17beedb84023860f1e6cd3a5bc20f` | `47508a87bdf5016a6a00dd08232205deb3ed23b21b858795274ea7d9c36ba55d` |
| **MD5** | `5ec6e402b23fd0da1ae950e8a7284623` | `5bd48bb5be287a5a685aa9cd6b1b8d9d` | `83e1473d79b60e2e94b28875abeabea5` |
| **SHA-1** | `fac96e070602283517742cbe09945811f083c257` | `a3885d2e236c1c7d5f1da616da2648f6b82859c2` | `bec1c09316db6a31ca934f71b7fe3c3b33971704` |
| **Imphash** | `d42595b695fc008ef2c56aabd8efd68e` (1 DLL: `kernel32.dll`, 46 funcs) | `f9abe9a7504ab65b3398bb39b863eb9b` (PE-sieve reconstructed IAT: 54 thunks) | `f9abe9a7504ab65b3398bb39b863eb9b` (PE-sieve reconstructed IAT: 54 thunks) |
| **File Type / Arch** | PE32+ (x64), Windows GUI (`Subsystem=2`), EntryPoint `0x70a60` | PE32+ (x64), Windows GUI (`Subsystem=2`), ImageBase `0x1417b0000`, EntryPoint `0x43b88` | PE32+ (x64), Windows GUI (`Subsystem=2`), ImageBase `0x1417b0000`, EntryPoint `0x43b88` |
| **Compile Timestamp** | `0x00000000` (`1970-01-01 00:00:00 UTC`) — **Standard Go compiler default** (not timestomping) | `0x00000000` (`1970-01-01 00:00:00 UTC`) — **Zeroed / Timestomped header** | `0x00000000` (`1970-01-01 00:00:00 UTC`) — **Zeroed / Timestomped header** |
| **Compiler / Obfuscator** | Go `1.24.2` (`CGO_ENABLED=0`, `-trimpath=true`, `GOARCH=amd64`, `GOOS=windows`), randomized `main.*` identifiers | Native x64 C/C++ (no Rich header); custom 10-op byte-cipher string obfuscator (949 strings), 32-bit API hashing, `rdtsc`/dead-math junk code, synthetic `.rdata` decoy strings | Identical image to Pass 1 except 20 mutable `.data` runtime bytes (`0x79104`, `0x89100`, `0x89f3c`, `0xc9b08..0xc9b21`, `0xc9b90`) |
| **Sections / Entropy** | 8 sections: `.text` (6.099), `.rdata` (4.963; embeds ~577 KB encrypted payload at `0x3ce400..0x45b400`, ent `7.71–7.997`), `.data` (4.680), `.pdata` (5.272), `.xdata` (1.783), `.idata` (3.944), `.reloc` (5.425), `.symtab` (5.108) | 4 sections: `.text` (`0x62000`, ent `6.529`), `.rdata` (`0x15000`, ent `6.337`), `.data` (`0x53000`, ent `2.073`), `.pdata` (`0x6f04`, ent `5.048`) | Identical section layout |
| **PDB Path** | None (`IMAGE_DIRECTORY_ENTRY_DEBUG` absent); Go module path `ApexMotionTechnologies/main.go` (`0x534400` Go buildinfo) | None (`IMAGE_DIRECTORY_ENTRY_DEBUG` absent) | None (`IMAGE_DIRECTORY_ENTRY_DEBUG` absent) |
| **Embedded Resources / Overlay** | No PE resource directory. Trailing 8,128-byte overlay at `0x56b800` (ent `7.687`) is strictly the `IMAGE_DIRECTORY_ENTRY_SECURITY` Authenticode PKCS#7 signature. | None | None |
| **Authenticode Signature** | **Self-signed** leaf cert (`Subject=Issuer: C=US, O=Apex Motion Technologies, CN=Apex Motion Technologies`, serial `B809D7DCC8362A880A33EF3EE0CFE892`, valid `2026-12-22 11:59:03 GMT` to `2027-12-29 11:59:03 GMT`, SHA-256 `B1:B8:DA:B0:F5:85:7B:4F:15:82:CC:CD:08:D1:ED:4A:4A:4A:1F:B5:9B:13:FB:2E:3D:1C:37:2E:B2:F5:D2:0C`), countersigned by DigiCert RFC 3161 Timestamp Responder (`signingTime: 2026-12-29 11:59:04 UTC`). | Absent (`pe.number_of_signatures == 0`) | Absent (`pe.number_of_signatures == 0`) |

### Family Attribution (Conservative)
- **Attribution:** **Unattributed Russian-Authored C/C++ Infostealer (`Protocol v3`, internal version `4.9`)**, delivered inside a **custom Go `1.24.2` reflective crypter/loader** masquerading under a self-signed `Apex Motion Technologies` certificate.
- **Evidence Basis:** Stage 2 self-identifies internally as version `4.9` (`02_sandbox_raw/ram_dumps/process_4508/1417b0000.exe` @ `0x0afc50` and decrypted string `[193]` @ `0x0c4c40`) speaking `Protocol v3` (`0x0c3f70`), contains an uncrypted-build MaaS warning dialog (`This is a VIRUS!!!! Do you want to run the file?\n\nTo remove the window, you must CRYPT FILE!`, decrypted string `[489]` @ `0x0c67cc`), and includes Russian-language diagnostic/operator strings (`=== Проверка среды ===`, `Dead drop: sepword '%s' не найден`, `Не удалось сгенерировать HWID`, `v20: ключ извлечён`, `Crypto: %d кошельков`, `Grabber: %d файлов`, `Telegram: %d файлов` in `04_decompiled/stage2_decrypted_strings.txt`). Because no canonical commercial family banner appears verbatim in either stage, attribution is conservatively anchored to **Protocol v3 Infostealer v4.9** rather than speculating on a rebranded MaaS name.

### False-Positive Disambiguation (Identity & Memory Dumps)
- **Benign `explorer.exe` `.shc` Dumps Excluded:** The four 4,096-byte `.shc` dumps under `02_sandbox_raw/dumps/process_5288/` and `02_sandbox_raw/ram_dumps/process_5288/` (`7df4156b1000.shc`–`7df4156e1000.shc`, `explorer.exe` PID 5288) are **benign Windows Direct2D/WARP JIT code**, NOT malware shellcode. Proof: (1) all four share the standard x64 WARP JIT prologue saving `rbp/r15..rbx` and XMM registers (`55 41 57 41 56 41 55 41 54 57 56 53 48 81 EC A8 00 00 00 44 0F 29 BC 24 90 00 00 00`), and (2) HollowsHunter Pass 1 baseline scan at `12/29/26 22:25:47` (`02_sandbox_raw/dumps/summary.json:L2-L54`) already flagged `explorer.exe` (`implanted_shc: 4`), `dwm.exe` (`3`), and `SearchApp.exe` (`2`) **before** sample PID 4508 was spawned at `22:25:51` (`02_sandbox_raw/procmon.csv:L99633`).
- **Synthetic Decoy Junk Strings Excluded:** Stage 2's `.rdata` section contains large blocks of synthetic anti-signature decoy strings—mutated technical identifiers (`0x063008..0x0637d0`, e.g., `abstrct_router`, `shadowDemtter`), gibberish prose (`0x06bd80..0x06ee70` and `0x070080..0x075040`, e.g., `Ci kuboi. Qifepruv bujig.`, `Xiwo (Loituy)`), and 54 random-looking synthetic GUIDs (`0x06ee78..0x06f70f`, e.g., `{9C495B32-DC27-4091-8AF3-E662BA726482}`)—which are inert bloat and not real COM CLSIDs or IOCs.
- **Authenticode OCSP URLs Excluded:** Static strings `hxxp://ocsp[.]digicert[.]com` (`03_parsed_intel/summary.txt:L62-L64`) originate solely from the embedded DigiCert RFC 3161 timestamp certificate chain inside Stage 1's PKCS#7 signature (`0x56b800`), not C2 infrastructure.

---

## 2. Evasion

### Dynamically Observed in Sandbox
- **In-Memory Reflective PE Loading (Self-Unpacking):** Stage 1 (`e5f2726b...exe`, Go `1.24.2`, `01_static/...`) decrypted its ~577 KB encrypted `.rdata` blob (`0x3ce400..0x45b400`) and reflectively mapped Stage 2 directly into PID 4508's own memory at `0x1417b0000` (`module_size: 0xd1000`, `MEM_PRIVATE`, `protection: 0x40` / `PAGE_EXECUTE_READWRITE`, `is_listed_module: 0`) within ~190 ms of launch (`02_sandbox_raw/ram_dumps/process_4508/scan_report.json:L27-L44`; `02_sandbox_raw/procmon.csv:L99633-L105734`). No child process was spawned and no payload was written to disk.
- **Self-Signed Authenticode Masquerading + Legitimate Timestamping:** Stage 1 carries a self-signed certificate for `Apex Motion Technologies` countersigned by `DigiCert SHA256 RSA4096 Timestamp Responder 2026 1` (`2026-12-29 11:59:04 UTC`) to spoof software legitimacy (`01_static/...` @ `0x56b800`, parsed in `04_decompiled/stage1_cert.der`).
- **ETW Blinding (11 Functions Patched in Memory):** Stage 2 function `0x35160` (called from `0x1895f`, logged via `  [etw] patches=%d` at `0x18972`) dynamically resolved `kernel32!VirtualProtect` (`0xc91b0`) and patched **11 ETW functions** across `advapi32.dll` and `ntdll.dll`: `EventWrite`, `EventWriteEx`, `EventWriteTransfer`, `EventWriteString`, `EventWriteStartScenario`, `EventWriteEndScenario`, `EventRegister`, `EtwEventWriteFull`, `EtwEventWriteNoRegistration`, `NtTraceEvent`, and `NtTraceControl` (`02_sandbox_raw/ram_dumps/process_4508/1417b0000.exe.imports.txt:L34-L50`). Confirmed dynamically executed via runtime memory flags in `1417b0000.exe`: `0xc90a0 == 1` (patched guard) and `0xc91a8 == 11` (patch count).
- **Dynamic 32-Bit API Hashing & Native `ntdll` Resolution:** Stage 2 resolves Win32/BCrypt/NT APIs by 32-bit export name hash (`0x6b70`, `0x7e30`) and resolves 35 native `ntdll.dll` `Nt*` functions (`NtClose` through `NtReleaseSemaphore`, decrypted in `.data` at `0x0c6950..0x0c6bf8`, reconstructed in `1417b0000.exe.imports.txt:L76-L116`).
- **Active Security Product (AV/EDR) Enumeration:** Stage 2 enumerated running processes (`CreateToolhelp32Snapshot`, `Process32FirstW`, `Process32NextW`) and loaded module prefixes for 10 AV vendors (`Avast`, `AVG`, `ESET`, `Trend Micro`, `Kaspersky`, `Windows Defender`, `Bitdefender`, `Norton`, `Malwarebytes`, `Dr.Web`; 32 process names including `MsMpEng.exe`, `AvastSvc.exe`, `ekrn.exe`, `avp.exe`, `bdagent.exe`, `MBAMService.exe`, plus 10 hooked-DLL prefixes `aswh`, `aswA`, `eamsi`, `eOPP`, `klhk`, `klfp`, `atcuf`, `symam`, `symef`, `tmmon` decrypted in RAM at `0x0c6328..0x0c67c0`). In FLARE-VM it reached `AV: none detected` (`0x0c63e4`).
- **Custom Multi-Op String Encryption & Code Obfuscation:** Stage 2 encrypts 949 strings in `.rdata` (`0x637e0`) driven by a 28-byte descriptor table at `0x82910` and a 10-operation byte-transform cipher (`0x349ec`, `0x34c5c`, `0x34edc`) accessed lazily via 932 stubs so only executed code paths decrypt their strings in RAM (129/949 decrypted in the sandbox; all 949 recovered statically via `04_decompiled/decrypt_all_strings.py` with 129/129 exact memory matches). Functions are further padded with `rdtsc`-based opaque junk arithmetic and synthetic `.rdata` decoy strings.
- **Timing / Tick Check:** `kernel32!GetTickCount` resolved at `0xc14a8` (`1417b0000.exe.imports.txt:L30-L32`) and `rdtsc` instructions embedded across Stage 2 functions.

### Static Capabilities — Unexecuted in Sandbox
- **`[Static Capability — Unexecuted in Sandbox]` Server-Gated Anti-VM & Anti-Analysis Suite (`antivm`):** Controlled by C2 JSON config flag `antivm` (`04_decompiled/stage2_decrypted_strings.txt:[013]`), so it did not run after FakeNet blocked C2 configuration. When enabled (`=== Проверка среды ===`, `[365]`), it checks:
  - **CPUID / Hypervisor & CPU Brand (`[213]-[225]`, `[327]-[336]`):** `VMware`, `VBox`, `KVMKVM`, `Xen`, `prl` (Parallels), `TCGTCG` (`QEMU/TCG`), `Microsoft`, `Virtual CPU`, `AMD Athlon(tm) processor` (`Bochs/AMD`).
  - **VM Registry Keys & Values (`[226]-[265]`, `[357]-[362]`):** 18 registry keys (`HARDWARE\ACPI\{DSDT,FADT,RSDT}\VBOX__`, `Oracle\VirtualBox Guest Additions`, `VBoxGuest`/`VBoxMouse`/`VBoxService`/`VBoxSF`/`VBoxVideo`, `VMware Tools`, `vioscsi`/`viostor`/`VirtIO-FS`/`netkvm`/`BALLOON`, `Microsoft\Virtual Machine\Guest\Parameters`) and BIOS/Video/SCSI identifiers (`SystemBiosVersion`, `VideoBiosVersion`, `SystemBiosDate` == `06/23/99`, `SystemManufacturer` == `innotek`, `SystemProductName` == `VirtualBox`/`VMWARE`/`BOCHS`).
  - **VM Drivers, Devices & Named Pipes (`[266]-[296]`, `[317]-[326]`, `[348]-[354]`):** 27 driver files under `System32\drivers` (`vmmouse.sys`, `vmci.sys`, `vmhgfs.sys`, `vm3dmp.sys`, `VBoxGuest.sys`, `viostor.sys`, etc.), 7 VirtualBox DLLs/EXEs, and 7 device/pipe paths (`\\.\HGFS`, `\\.\vmci`, `\\.\VBoxGuest`, `\\.\VBoxMiniRdrDN`, `\\.\pipe\VBoxTrayIPC`, etc.).
  - **SMBIOS, MAC OUI, Windows, Wine & Sleep-Patching (`[297]-[310]`, `[337]-[347]`):** SMBIOS hardware strings (`vbox`, `qemu`, `Bochs`, `Virtual Machine`, `VRTUAL`), `iphlpapi.dll` MAC prefix check (`%02x:%02x:%02x`), `VBoxTrayToolWndClass`, `wine_get_unix_file_name`, and `Sleep patched` timing verification.
  - **VM & Analysis Tool Process Blacklist (`[369]-[428]`):** 10 VM guest processes (`vmtoolsd.exe`, `vmwaretray.exe`, `VGAuthService.exe`, `vboxservice.exe`, `qemu-ga.exe`, `vdagent.exe`, etc.) and 30 debugger/analysis tools (`ollydbg.exe`, `x64dbg.exe`, `windbg.exe`, `ida64.exe`, `procmon64.exe`, `wireshark.exe`, `fiddler.exe`, `processhacker.exe`, `frida.exe`, `httpdebugger.exe`, etc.). Detected environments trigger an evasion report to C2 (`среда: обнаружена — отправка отчёта`, `[366]`).
- **`[Static Capability — Unexecuted in Sandbox]` Parent-PID Spoofing (`explorer.exe`) & Earlybird Spawning:** Uses spoofed parent process attributes (`explorer.exe`, `[181]-[184]`, `[429]`, `[675]-[678]`) when spawning headless browser instances for credential extraction.
- **`[Static Capability — Unexecuted in Sandbox]` Avast AV Evasion Branch:** Explicitly skips browser file copying when Avast is detected (`%s  %s: skip (Avast AV)%s`, `[581]-[582]`).
- **`[Static Capability — Unexecuted in Sandbox]` Uncrypted-Build Operator Warning:** Function around `0x1c7bf` displays a `MessageBoxA` (`Warning`: `This is a VIRUS!!!! Do you want to run the file?\n\nTo remove the window, you must CRYPT FILE!`, `[489]-[490]`) unless suppressed by crypting/build flags.

---

## 3. Persistence

### Dynamically Observed in Sandbox
- **No Persistence Installed:** Zero registry `Run` keys, zero scheduled tasks, and zero startup files were added during detonation:
  - `02_sandbox_raw/reg_before.txt` and `02_sandbox_raw/reg_after.txt` are byte-identical (479 bytes).
  - `02_sandbox_raw/tasks_before.txt` and `02_sandbox_raw/tasks_after.txt` are byte-identical (23,675 bytes).
  - `02_sandbox_raw/persistence_diff.txt` is empty (0 bytes); `02_sandbox_raw/sandbox_meta.json` confirms `dropped_files_count: 0`.
  - All 144 `RegCreateKey` events by PID 4508 in `02_sandbox_raw/procmon.csv` were `REG_OPENED_EXISTING_KEY` from Windows networking/TLS (`Tcpip`, `Schannel`, `SystemCertificates`).
- **Staging / Working Directory Created:** PID 4508 dynamically created directory `C:\ProgramData\b0168b4dd9a` at `10:25:51.6015226 PM` (`02_sandbox_raw/procmon.csv:L107610`, `CreateFile`, `Disposition: Create`, `Options: Directory`, `SUCCESS`; string also present in Stage 2 `.data` at `0x0b0195` and `0x0c91c0`). No files were written inside it prior to C2 check-in failure.

### Static Capabilities — Unexecuted in Sandbox
- **`[Static Capability — Unexecuted in Sandbox]` Single-Instance Mutex & Command-Line Guard:** Stage 2 resolves `ntdll!NtCreateMutant` (`0x0c6ba8`), `\BaseNamedObjects\` (`[501]`), and references build-specific token `uv5jgtoo` (`0x0c4ce0`, caller `0x406d3`) alongside retry logging (`Another instance running, waiting (%d attempts)`, `Mutex acquired on attempt %d/%d`, `[491]-[493]`), plus a command-line substring check for `colosk3272` (`0x0c4d48`, caller `0x43b68`).
- **`[Static Capability — Unexecuted in Sandbox]` Staging Directory Cleanup:** Contains `cmd.exe /c rmdir /s /q "%s"` (`[159]`) to erase temporary user-data/staging folders after exfiltration (`cleanup udd: %s (skipped %d loader files)`, `[160]`).
- **`[Static Capability — Unexecuted in Sandbox]` Registry Write API Reference:** Static triage flagged `RegSetValueEx` in Stage 1 (`03_parsed_intel/summary.txt:L50`), consistent with Go standard library/runtime references; no `RegSetValue` calls occurred in ProcMon.

---

## 4. Network / C2

### Dead-Drop Resolver & C2 Check-In Architecture (Dynamically Observed)
Stage 2 decrypts its patched builder configuration from `0x78080` (`0x156a8`) into `.data` (`0x0aec90..0x0afd10`) and executes a `Protocol v3` dead-drop resolution loop via `winhttp.dll` (`1417b0000.exe.imports.txt:L56-L69`; `02_sandbox_raw/procmon.csv:L107691`):

1. **Dead-Drop Fetch (`GET`):** Sends HTTPS `GET` to each dead-drop profile URL looking for delimiter (`sepword`) `huj0` (`0x0aed90`, `0x0aefd0`) surrounding the active C2 domain (supporting AES-encrypted `ENC` domains derived from passphrase `Glasikprostik`, `[115]-[121]`, `[207]`).
2. **Direct-Gate Fallback (`POST /gate`):** When FakeNet-NG returned a generic HTML page without `huj0`, Stage 2 logged `Sepword not found, trying direct: %s` (`0x0c47a4`) and immediately appended `/gate` to the dead-drop URL, submitting an HTTPS `POST` with `multipart/form-data`.

| Role | Defanged URL / Domain | Method & Activity | Evidence / Proof Chain |
| :--- | :--- | :--- | :--- |
| **Dead-Drop 1 (Primary)** | `hxxps://telegram[.]me/m37xs` | 37x `GET` (dead-drop lookup) + 37x `POST` to `/m37xs/gate` | `02_sandbox_raw/fakenet/fakenet_err.log:L13,L18,L62`; `http_20261229_222552.txt`; `1417b0000.exe` @ `0x0aec90` |
| **Dead-Drop 2 (Secondary)** | `hxxps://steamcommunity[.]com/profiles/76561198580933218` | 37x `GET` (dead-drop lookup) + 37x `POST` to `/profiles/76561198580933218/gate` | `02_sandbox_raw/fakenet/fakenet_err.log:L91,L94,L131`; `http_20261229_222553.txt`; `1417b0000.exe` @ `0x0aeed0,0x0afd10` |
| **Hardcoded Fallback C2** `[Static Capability — Unexecuted in Sandbox]` | `hxxps://h7[.]bravobet[.]org/z7` | Unexecuted default template C2 used only when patched config flag at `0x78080` is `0` (`0x15408` -> `0x1550c`) | `04_decompiled/stage2_decrypted_strings.txt:[195]` (`0x0c4c68`); default `build_id` `91034fce3dbff1ef03f402ee4425a9ca` (`[194]`) |

### Observed HTTP Protocol Fingerprints & Beacon Cadence
- **User-Agent:** `Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:162.0) Gecko/20100101 Firefox/162.0` (`02_sandbox_raw/fakenet/http_20261229_222552.txt`; `1417b0000.exe` @ `0x0aedd0`). Note the anomalous spoofed Firefox `162.0` paired with a Chromium-style multipart boundary (`----WebKitFormBoundary[A-G]{16}`, using exclusively uppercase letters `A`–`G`, e.g., `----WebKitFormBoundaryCBDGFFCCAFCADAAD`).
- **Observed Check-In Body (`Content-Length: 423`, `multipart/form-data`):**
  - `build_id` = `c87ffbcfe10e165a24c3769051c7601f` (`1417b0000.exe` @ `0x0afc90`)
  - `hwid` = `ca8fc8dc8ecebb0bba1205f5efc80f4282af39c545cb8250cdecfe70728ded89` — verified exact `SHA-256` of sandbox `MachineGuid` `a5cf53f7-bc6c-4dfc-82e7-d88a76300ad4` (`02_sandbox_raw/procmon.csv:L107527`)
  - `format` = `json`
- **Beacon Cadence:** **37 complete retry rounds (148 HTTPS requests total)** over 105 seconds (`12/29/26 10:25:52 PM` through `10:27:37 PM`, `02_sandbox_raw/fakenet/fakenet_err.log:L18-L3977`), with an average inter-round interval of **2.92 seconds** (range 1–4 s).
- **Cryptographic Material:** 32-byte AES-256-GCM key `4f8a2b1c9d3e7f6a0b5c1d8e2f9a4b7c6d3e0f1a2b5c8d9e0f1a2b3c4d5e6f7a` (`0x0c4d54`, initialized at `0xc9b48`, flag `0xc9b68 == 1`, `ChainingModeGCM` @ `0x0c4208`); dead-drop `ENC` domain key passphrase `Glasikprostik` (`0x0c4d38`, `0x3e795`).
- **Exfiltration Form Fields `[Static Capability — Unexecuted in Sandbox]`:** Log upload uses `token`, `build_id`, `mode=lg`, `l` (`[084]-[088]`); file/data uploads use `file_name`, `file_data`, `file`, `mode`, `data`, `format=json` (`[201]-[205]`, `[364]`).

### False-Positive Disambiguation (Network)
- **FakeNet-NG Sinkhole IP Excluded:** `192[.]0[.]2[.]123:443` (`02_sandbox_raw/procmon.csv:L121235`) is FakeNet-NG's RFC 5737 TEST-NET-1 loopback redirect, NOT a real C2 IP.
- **OS / Background Telemetry Excluded:** `watson[.]events[.]data[.]microsoft[.]com` (43 DNS / 9 HTTP), `mobile[.]events[.]data[.]microsoft[.]com` (2 DNS / 2 HTTP), `ctldl[.]windowsupdate[.]com`, `ecs[.]office[.]com`, `clients[.]config[.]office[.]net`, `g[.]live[.]com`, `msedge[.]api[.]cdp[.]microsoft[.]com`, `c[.]pki[.]goog`, and `mandiant[.]com` (FakeNet default cert/banner) in `02_sandbox_raw/fakenet/fakenet_err.log` and `packets_20261229_222550.pcap` are benign Windows/sandbox background traffic.

---

## 5. Capabilities & Post-Exploitation

### Dynamically Observed in Sandbox
- **Host HWID Generation:** Read `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid` (`a5cf53f7-bc6c-4dfc-82e7-d88a76300ad4`, `02_sandbox_raw/procmon.csv:L107527,L107558,L132940,L132943`) and hashed it via `bcrypt.dll` (`SHA256`, `0x0c48dc`) into the 64-character hex `hwid`.
- **Working Directory Creation, ETW Blinding, AV Recon & C2 Handshake:** Created `C:\ProgramData\b0168b4dd9a`, patched 11 ETW functions, performed AV process/DLL reconnaissance (`AV: none detected`), and repeatedly polled both dead-drops for server-pushed JSON collection rules.

### Static Capabilities — Unexecuted in Sandbox
All 949 encrypted strings in Stage 2 were decrypted statically (`04_decompiled/stage2_decrypted_strings.txt`, verified 129/129 against runtime memory). Because FakeNet never returned a valid JSON C2 config, the following modules remained unexecuted:
- **`[Static Capability — Unexecuted in Sandbox]` Chromium v10 (`DPAPI`) & v20 App-Bound Encryption (`APPB`) Bypass (`[593]-[649]`, `[672]-[682]`):**
  - Acquires `SeDebugPrivilege`, locates running or launches headless Chromium browsers (`--no-first-run --disable-extensions --headless --disable-logging --log-level=3 --user-data-dir="%s" about:blank`, `[180]`, `[673]`) with parent-PID spoofing (`explorer.exe`).
  - Extracts `Local State` `"encrypted_key"` (`DPAPI` v10 and `APPB` v20), then performs **process fork-scanning** (`NtCreateProcessEx`, `NtQueryVirtualMemory`, `NtReadVirtualMemory`) and **APC-based in-process decryption** (`NtOpenThread`, `NtQueueApcThreadEx`, `CryptUnprotectMemory` from `crypt32.dll`/`dpapi.dll`) to dump v20 master keys (`%s_key.txt`, `%s_v20.txt`).
- **`[Static Capability — Unexecuted in Sandbox]` Multi-Browser Credential, Cookie, History & Extension Theft (`[558]-[591]`, `[650]-[671]`):**
  - Targets server-configured Chromium (`Login Data`, `Login Data For Account`, `Network\Cookies`, `History`, `Web Data`) and Firefox (`logins.json`, `key4.db`, `cookies.sqlite`, `places.sqlite`, `formhistory.sqlite`, `cert9.db`, `prefs.js`) databases, plus browser extensions (`Local Extension Settings`, `Sync Extension Settings`, `IndexedDB`, `chrome-extension_%s_0.indexeddb.leveldb`, `moz-extension+++...`).
  - Bypasses locked browser files via Windows Restart Manager (`rstrtmgr.dll`: `RmStartSession`, `RmRegisterResources`, `RmGetList`, `RmShutdown`, `[168]-[174]`), handle duplication/stealing (`NtDuplicateObject`), file mapping, and killing browser processes (`[files] killing browsers before copy...`, `[065]`).
- **`[Static Capability — Unexecuted in Sandbox]` Cryptocurrency Wallet Theft (`[007]`, `[049]`, `[056]`, `[661]`, `[946]-[948]`):** Server-configurable desktop and browser-extension wallet harvesting (`Wallet Rules`, `Wallets`, `Crypto: %d кошельков`) with handle-stealing support.
- **`[Static Capability — Unexecuted in Sandbox]` Cloud, Developer & Social Token/Session Harvesting:**
  - **Azure CLI / MSAL (`[011]`, `[547]-[557]`):** Steals `.azure\{accessTokens.json, azureProfile.json, msal_token_cache.json, TokenCache.dat}` -> `Soft\Azure\...`.
  - **Cursor AI IDE (`[788]-[799]`):** Reads `Cursor\Local State` and queries `Cursor\User\globalStorage\state.vscdb` via `winsqlite3.dll` (`SELECT value FROM ItemTable WHERE key = 'cursorAuth/accessToken'`, `cursor-safe-storage:v1:`) -> `Soft\Cursor\tokens.txt`.
  - **Discord (`[008]`, `[800]-[817]`):** Extracts and decrypts `dQw4w9WgXcQ` AES-GCM tokens from Discord desktop clients (`discord`, `discordcanary`, `discordptb`), Chromium `Local Storage\leveldb`, and Firefox `storage\default\https+++discord[.]com\ls\data.sqlite` -> `Soft\Discord\tokens.txt`.
  - **Steam (`[010]`, `[818]-[841]`):** Queries `Software\Valve\Steam` (`SteamPath`/`InstallPath`), collects `loginusers.vdf`, `ssfn*`, `config.vdf`, `DialogConfig*.vdf`, `libraryfolders.vdf`, AND **scans `steam.exe` process memory** (`NtReadVirtualMemory` / `NtQueryVirtualMemory`) for JWT tokens (`eyAidHlwIjogIkpXVC`) -> `Soft\Steam\steam_tokens.txt`.
  - **Telegram Desktop & Web (`[009]`, `[843]-[866]`):** Collects `Telegram Desktop\tdata` (`key_datas`, `settingss`, `map*`) AND extracts Telegram Web (`hxxps://web[.]telegram[.]org`) `auth_key` entries (`account1`..`account9`) from Chromium browser profiles -> `Soft\Telegram\Web\tg_%s_%s_account%d.json`.
- **`[Static Capability — Unexecuted in Sandbox]` FTP/SSH Credential Theft (`[059]`, `[685]-[706]`):** Parses `FileZilla\recentservers.xml` (base64 passwords) and registry `HKCU\Software\Martin Prikryl\WinSCP 2\Sessions` (`HostName`, `UserName`, `Password`, `PortNumber`) -> `passwords.txt`.
- **`[Static Capability — Unexecuted in Sandbox]` Configurable File Grabber (`[017]`, `[050]`, `[710]-[735]`):** Recursively harvests files matching server masks/depth/size limits across `%DESKTOP%`, `%DOCUMENTS%`, `%DOWNLOADS%`, `%USERPROFILE%`, `%APPDATA%`, `%LOCALAPPDATA%`, `%PROGRAMFILES%`, `%PROGRAMDATA%`, `%RECENT%`, `%DRIVE_REMOVABLE%`, and `%DRIVE_FIXED%`, compressing archives into `.zip` and uploading via a multi-threaded worker pool (`Sending %lu files in %d threads`, `[540]-[546]`).
- **`[Static Capability — Unexecuted in Sandbox]` Host Profiling & Screen Capture (`[012]`, `[777]-[783]`, `[867]-[943]`):** Generates `information.txt` (`Work Dir: In memory`, OS version/build, username, computer name, display resolution, CPU/cores/threads, RAM, GPU via `Class\{4d36e968-e325-11ce-bfc1-08002be10318}`, installed software via `Uninstall`, detected AV) and captures `screenshot.jpg` via `gdi32.dll`/`gdiplus.dll`.
- **`[Static Capability — Unexecuted in Sandbox]` Dual Next-Stage Loaders (`Loader` & `MemLoader`, `[014]`, `[736]-[776]`):**
  - **URL Loader (`Loader`):** Downloads remote `.exe`, `.dll` (`cmd /c start "" rundll32.exe "%s"`), or `.ps1` (`powershell.exe -ExecutionPolicy Bypass -WindowStyle Hidden -NoProfile -File "%s"`).
  - **Reflective In-Memory Loader (`MemLoader`):** Accepts hex-encoded AES-256-GCM encrypted x64 PE payloads from C2, decrypts in RAM, reflectively maps x64 DLLs (import resolution, `DllMain`, optional exported function in a new thread), or writes/launches EXEs.

---

## 6. Detection & MITRE ATT&CK

### MITRE ATT&CK Mapping

| Tactic | Technique ID | Official Technique Name | Status & Evidence |
| :--- | :--- | :--- | :--- |
| Defense Evasion | `T1027.002` | Obfuscated Files or Information: Software Packing | **Dynamic:** Go `1.24.2` crypter (`01_static/...`) unpacks Stage 2 (`1417b0000.exe`) from ~577 KB encrypted `.rdata` blob (`0x3ce400..0x45b400`) |
| Defense Evasion | `T1027.007` | Obfuscated Files or Information: Dynamic API Resolution | **Dynamic:** Stage 2 resolves Win32/BCrypt/NT APIs via 32-bit export hashing (`0x6b70`, `0x7e30`) and 35 `ntdll` `Nt*` functions |
| Defense Evasion | `T1027` | Obfuscated Files or Information | **Dynamic:** Stage 2 encrypts 949 strings via custom 10-op byte cipher (`0x82910`, `0x349ec`) + `rdtsc` junk code + synthetic `.rdata` decoys |
| Defense Evasion | `T1620` | Reflective Code Loading | **Dynamic:** Stage 1 reflectively maps x64 PE into PID 4508 at `0x1417b0000` (`MEM_PRIVATE`, `RWX`); **Static (`MemLoader`):** Stage 2 reflectively maps C2-pushed x64 DLLs |
| Defense Evasion | `T1562.006` | Impair Defenses: Indicator Blocking | **Dynamic:** Stage 2 patches 11 ETW functions (`EventWrite*`, `EtwEventWrite*`, `NtTraceEvent`, `NtTraceControl`) via `VirtualProtect` (`0xc91a8 == 11`) |
| Defense Evasion | `T1553.002` | Subvert Trust Controls: Code Signing | **Dynamic:** Stage 1 signed with self-signed `Apex Motion Technologies` cert countersigned by DigiCert timestamp (`0x56b800`) |
| Defense Evasion | `T1070.006` | Indicator Removal: Timestomp | **Dynamic:** Stage 2 PE `TimeDateStamp` zeroed (`0x00000000`) |
| Defense Evasion | `T1497.001` | Virtualization/Sandbox Evasion: System Checks | **`[Static Capability — Unexecuted in Sandbox]`:** Server-gated `antivm` module checks CPUID, SMBIOS, MAC OUI, 18 VM registry keys, 27 drivers, 7 devices/pipes, 40 VM/analysis processes, Wine |
| Defense Evasion | `T1497.003` | Virtualization/Sandbox Evasion: Time Based Evasion | **Dynamic / Static:** `GetTickCount` (`0xc14a8`), `rdtsc` checks, and `[Static]` `Sleep patched` detection (`[345]`) |
| Defense Evasion | `T1134.004` | Access Token Manipulation: Parent PID Spoofing | **`[Static Capability — Unexecuted in Sandbox]`:** Earlybird headless browser launch spoofing `explorer.exe` as parent (`[183]`, `[677]`) |
| Discovery | `T1518.001` | Software Discovery: Security Software Discovery | **Dynamic:** Enumerates 10 AV vendors' processes and 10 AV/EDR hook DLL prefixes (`0x0c6328..0x0c67c0`) |
| Discovery | `T1082` | System Information Discovery | **Dynamic:** Queries `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid` (`procmon.csv:L107527`); **Static:** OS/CPU/RAM/GPU/installed-software inventory (`information.txt`) |
| Command and Control | `T1102.001` | Web Service: Dead Drop Resolver | **Dynamic:** Polls `hxxps://telegram[.]me/m37xs` and `hxxps://steamcommunity[.]com/profiles/76561198580933218` using sepword `huj0` (`fakenet_err.log:L18,L94`) |
| Command and Control | `T1071.001` | Application Layer Protocol: Web Protocols | **Dynamic:** HTTPS `POST .../gate` with `multipart/form-data`, `build_id`, `hwid`, `format=json` (`http_20261229_222552.txt`) |
| Command and Control | `T1573.001` | Encrypted Channel: Symmetric Cryptography | **Dynamic / Static:** Initializes 32-byte AES-256-GCM key (`bcrypt.dll`, `ChainingModeGCM`, `0xc9b48`) and dead-drop `ENC` domain decryption (`Glasikprostik`) |
| Credential Access | `T1555.003` | Credentials from Password Stores: Credentials from Web Browsers | **`[Static Capability — Unexecuted in Sandbox]`:** Chromium v10 (`DPAPI`) + v20 (`APPB` fork-scan/APC) and Firefox credential theft (`[558]-[649]`) |
| Credential Access | `T1539` | Steal Web Session Cookie | **`[Static Capability — Unexecuted in Sandbox]`:** Chromium `Network\Cookies`, Firefox `cookies.sqlite`, Discord/Telegram Web/Steam JWT tokens (`[562]`, `[800]-[866]`) |
| Credential Access | `T1528` | Steal Application Access Token | **`[Static Capability — Unexecuted in Sandbox]`:** Azure CLI/MSAL (`accessTokens.json`, `msal_token_cache.json`) and Cursor IDE (`cursorAuth/accessToken`) (`[547]-[557]`, `[788]-[799]`) |
| Collection | `T1005` | Data from Local System | **`[Static Capability — Unexecuted in Sandbox]`:** Configurable file grabber, crypto wallets, FileZilla/WinSCP, Telegram `tdata` (`[685]-[735]`, `[844]`, `[946]`) |
| Collection | `T1113` | Screen Capture | **`[Static Capability — Unexecuted in Sandbox]`:** Desktop capture to `screenshot.jpg` via `gdi32.dll`/`gdiplus.dll` (`[777]-[783]`) |
| Execution | `T1059.001` | Command and Scripting Interpreter: PowerShell | **`[Static Capability — Unexecuted in Sandbox]`:** `Loader` executes `.ps1` payloads via `powershell.exe -ExecutionPolicy Bypass -WindowStyle Hidden -NoProfile -File` (`[743]`) |

### Sigma / EDR & Network Hunting Guidance
1. **Network Hunting (High Signal):** Alert on HTTPS `POST` requests to `*/gate` (or any host) combining a **Firefox `rv:` User-Agent** (specifically spoofed `Firefox/162.0`) with a **`multipart/form-data; boundary=----WebKitFormBoundary[A-G]{16}`** header and form fields `build_id` + `hwid` + `format=json`. Also alert on non-browser processes issuing `GET` requests to `telegram[.]me/*` or `steamcommunity[.]com/profiles/*` followed immediately by `POST /*/gate`.
2. **EDR / Process Telemetry:**
   - Alert on unsigned or self-signed Go Windows GUI executables (`kernel32.dll`-only IAT) creating `PAGE_EXECUTE_READWRITE` private memory regions (`MEM_PRIVATE`) followed by `VirtualProtect` calls targeting `ntdll!EtwEventWrite*` / `ntdll!NtTraceEvent` / `advapi32!EventWrite*`.
   - Alert on non-installer processes creating random 11-character hex directories directly under `C:\ProgramData\` (e.g., `C:\ProgramData\b0168b4dd9a`) immediately after reading `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid`.
   - Hunt for Chromium v20 App-Bound Encryption bypass behavior: non-browser processes invoking `NtCreateProcessEx` or `NtQueueApcThreadEx` against `chrome.exe`/`msedge.exe`/`brave.exe`, or spawning Chromium with `--headless --disable-extensions --user-data-dir=` under a spoofed `explorer.exe` parent.
3. **Host Indicator Sweep:** Search for self-signed Authenticode cert serial `B809D7DCC8362A880A33EF3EE0CFE892` (`Apex Motion Technologies`) and staging directory `C:\ProgramData\b0168b4dd9a`.

### YARA Summary
- **Rule File:** `protocolv3_stealer.yar` (contains two family-level rules):
  - `Win64_Infostealer_ProtocolV3_Unpacked_Stage2`: Targets the Stage 2 x64 infostealer family via its custom 10-operation string-decryptor bytecode (`op6` bit-reversal, `op7` nibble-Feistel, 28-byte descriptor guard `idx * 0x15 + 0x367`, and high count of 26-byte lazy string-getter stubs) plus runtime-decrypted `Protocol v3` / ETW / dead-drop markers — detecting both cold unpacked PEs and live RAM dumps.
  - `Win64_Crypter_GoReflective_ProtocolV3_Stage1`: Targets the Stage 1 Go Windows x64 GUI reflective loader family via Go buildinfo, single-DLL (`kernel32.dll`) import table, reflective WinAPI strings (`NewLazyDLL`, `MustFindProc`, `VirtualAlloc`, `VirtualProtect`, `syscall.Syscall`), and large `.rdata` payload container (`> 2 MB`) with embedded Authenticode signature.
