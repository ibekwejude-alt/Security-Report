# Malware Triage Scorecard

- **Case ID:** `case_603b7bddeae04a6ae290d018c6ab9499e58666079c7f87f1ee354068700a84af`
- **Triage Date:** `2026-12-31`
- **Analyst:** Jude Ibekwe
- **Classification:** `Malicious — Two-Stage Information Stealer & Loader (80 MiB Padded Go Reflective Crypter + Russian-Authored x64 C/C++ Protocol v3 Infostealer v4.9 with Claude Desktop/Code OAuth Theft)`

---

## 1. Identity

### Stage 1 (On-Disk Loader) vs. Stage 2 (Unpacked RAM Dump) Summary

| Attribute | Stage 1 (On-Disk Sample) | Stage 2 (Unpacked RAM Dump — Pass 1) | Stage 2 (Unpacked RAM Dump — Pass 2) |
| :--- | :--- | :--- | :--- |
| **Artifact Path** | `01_static/603b7bddeae04a6ae290d018c6ab9499e58666079c7f87f1ee354068700a84af.exe` | `02_sandbox_raw/dumps/process_1940/145a30000.603b7bddeae04a6ae290d018c6ab9499e58666079c7f87f1ee354068700a84af.exe` | `02_sandbox_raw/ram_dumps/process_1940/145a30000.603b7bddeae04a6ae290d018c6ab9499e58666079c7f87f1ee354068700a84af.exe` |
| **File Size** | 87,708,552 bytes (83.65 MiB) | 626,436 bytes (611.75 KiB) | 626,436 bytes (611.75 KiB) |
| **SHA-256** | `603b7bddeae04a6ae290d018c6ab9499e58666079c7f87f1ee354068700a84af` | `e6429fe1ef612af4e28d78313c8ac7f273b8ba36f17c5d236be1e1056919cb47` | `65290de48f7c29996ac2257c81850bf9a3014c57fb32c6cf5854416ae2baf3ef` |
| **MD5** | `4779bd9ab4ab3e0f986223131f101675` | `818512d71e9d086ffa116b15230f7c1d` | `e7d3476e6f45c7057a9ecbeca6ee5619` |
| **SHA-1** | `9ec5d099060daf1c261760fc6215ba328df1a008` | `87ebc6ce787599cc57679ea24b3596b0526f38ab` | `efe94e075f660275a495e02b4a16f80e2062eb3c` |
| **Imphash** | `d42595b695fc008ef2c56aabd8efd68e` (1 DLL: `kernel32.dll`, 46 funcs) | `f9abe9a7504ab65b3398bb39b863eb9b` (PE-sieve reconstructed IAT: 54 thunks) | `f9abe9a7504ab65b3398bb39b863eb9b` (PE-sieve reconstructed IAT: 54 thunks) |
| **File Type / Arch** | PE32+ (x64), Windows GUI (`Subsystem=2`), ImageBase `0x400000`, EntryPoint `0x72180` | PE32+ (x64), Windows GUI (`Subsystem=2`), ImageBase `0x145a30000`, EntryPoint `0x24a20` | PE32+ (x64), Windows GUI (`Subsystem=2`), ImageBase `0x145a30000`, EntryPoint `0x24a20` |
| **Compile Timestamp** | `0x00000000` (`1970-01-01 00:00:00 UTC`) — **Standard Go compiler default** (not timestomping) | `0x00000000` (`1970-01-01 00:00:00 UTC`) — **Zeroed / Timestomped header** | `0x00000000` (`1970-01-01 00:00:00 UTC`) — **Zeroed / Timestomped header** |
| **Compiler / Packer / Obfuscator** | Go `1.24.1` (`CGO_ENABLED=0`, `-trimpath=true`, `GOARCH=amd64`, `GOOS=windows`, `GOAMD64=v1`), randomized `main.*` identifiers (95 digit-containing `main.*` symbols) + 80 MiB trailing random padding | Native x64 C/C++ (no Rich header); custom 10-op byte-cipher string obfuscator (1,005 strings, 989 lazy stubs), dynamic API resolution, 247 `rdtsc` instructions + opaque dead-math junk | Identical image to Pass 1 except 6 mutable `.data` bytes: runtime counter at `0x090eb0` (`341` -> `579`) and xorshift32 PRNG state at `0x090f20` (`0x5d3626a8` -> `0x68bf9082`) |
| **Sections / Entropy** | 8 sections: `.text` (6.152), `.rdata` (6.265; embeds ~336 KiB high-entropy encrypted payload at `0x255600..0x2a9600`, ent `7.820–7.931`), `.data` (4.070), `.pdata` (5.257), `.xdata` (1.778), `.idata` (3.946), `.reloc` (5.417), `.symtab` (5.159) | 5 sections: `.text` (`0x3e000`, ent `6.362`), `.rdata` (`0x0a000`, ent `6.826`), `.data` (`0x49000`, ent `0.815`), `.pdata` (`0x05000`, ent `5.041`), `.reloc` (`0x01f04`, ent `2.565`) | Identical section layout |
| **PDB Path** | None (`IMAGE_DIRECTORY_ENTRY_DEBUG` absent); Go buildinfo module `QuantumMotion` (`0x364000`), source `QuantumMotion/main.go` | None (`IMAGE_DIRECTORY_ENTRY_DEBUG` absent) | None (`IMAGE_DIRECTORY_ENTRY_DEBUG` absent) |
| **Embedded Resources / Overlay** | No PE resource directory. Overlay starts at `0x3a3400` (`83,894,152` bytes total): first `8,072` bytes (`0x3a3400..0x3a5388`) are the `WIN_CERTIFICATE` PKCS#7 blob, followed by exactly **83,886,080 bytes (80 MiB)** of random binary padding (`0x3a5388..0x53a5388`, entropy `7.99991`). | None | None |
| **Authenticode Signature** | **Self-signed & Integrity-Broken:** Leaf cert `Subject=Issuer: C=US, O=Quantum Motion, CN=Quantum Motion` (serial `265A2D63F88331DF451D68297FE03633`, valid `2026-12-24 13:21:17 GMT` to `2027-12-31 13:21:17 GMT`, SHA-256 `E7:1E:00:67:34:A2:76:0E:94:D7:C4:62:19:E0:2D:5A:01:E1:C0:35:8B:D6:DD:6E:E8:F5:F4:CD:BB:3F:E4:C8`), countersigned by `DigiCert SHA256 RSA4096 Timestamp Responder 2026 1` (`signingTime: 2026-12-31 13:21:20 UTC`). Appending 80 MiB after `0x3a5388` invalidates the Authenticode PE digest. | Absent (`pe.number_of_signatures == 0`) | Absent (`pe.number_of_signatures == 0`) |

### Family Attribution (Conservative)
- **Attribution:** **Unattributed Russian-Authored x64 C/C++ Infostealer (`Protocol v3`, internal version `4.9`)**, packaged inside a **padded Go `1.24.1` reflective crypter/loader** masquerading under a self-signed `Quantum Motion` certificate.
- **Evidence Basis:** Stage 2 self-identifies internally as version `4.9` (`02_sandbox_raw/dumps/process_1940/145a30000...exe` @ `0x076b70` and decrypted string `[193]` @ `0x08bb60`) speaking `Protocol v3` (`0x08ae90`), includes an uncrypted-build MaaS operator warning dialog (`This is a VIRUS!!!! Do you want to run the file?\n\nTo remove the window, you must CRYPT FILE!`, decrypted string `[489]` @ `0x08d6ec`), and contains Russian-language diagnostic/telemetry strings (`=== Проверка среды ===`, `Dead drop: sepword '%s' не найден`, `Не удалось сгенерировать HWID`, `v20: ключ извлечён`, `Crypto: %d кошельков`, `Grabber: %d файлов`, `Telegram: %d файлов`, `[claude] Итого: %d вход(ов)` in `04_decompiled/stage2_decrypted_strings.txt`). Compared to earlier v4.9 builds (949 encrypted strings), this 1,005-string build adds a dedicated **Anthropic Claude Desktop / Claude Code OAuth & Session Stealer** (`[784]`, `[801]-[855]`). Because no canonical commercial MaaS brand name appears verbatim, attribution is conservatively maintained as **Protocol v3 Infostealer v4.9**.

### False-Positive Disambiguation (Identity & Memory Dumps)
- **Benign `explorer.exe` `.shc` Dumps Excluded:** The four 4,096-byte `.shc` dumps under `02_sandbox_raw/dumps/process_5288/` and `02_sandbox_raw/ram_dumps/process_5288/` (`7df4156b1000.shc`–`7df4156e1000.shc`, `explorer.exe` PID 5288) are **benign Windows Direct2D/WARP JIT code**, NOT malware shellcode. Proof: (1) all four begin with the standard x64 WARP JIT prologue saving `rbp/r15..rbx` and XMM registers (`55 41 57 41 56 41 55 41 54 57 56 53 48 81 EC A8 00 00 00 44 0F 29 BC 24 90 00 00 00 44 0F 29 B4`, verified in `04_decompiled/analyze_case.out`), and (2) HollowsHunter Pass 1 baseline scan at `12/31/26 17:42:25` (`02_sandbox_raw/dumps/summary.json:L2-L35`; `02_sandbox_raw/hh_pass1_out.log:L138-L148`) already flagged `explorer.exe` (`implanted_shc: 4`), `dwm.exe` (`3`), and `SearchApp.exe` (`2`) **four seconds before** sample PID 1940 launched at `5:42:29.649 PM` (`02_sandbox_raw/procmon.csv:L130797`).
- **Authenticode DigiCert PKI URLs Excluded:** Embedded URLs inside Stage 1's PKCS#7 signature blob (`04_decompiled/stage1_cert.der`)—`hxxp://ocsp[.]digicert[.]com`, `hxxp://cacerts[.]digicert[.]com/...`, and `hxxp://crl3[.]digicert[.]com/...`—belong solely to the DigiCert RFC 3161 timestamping certificate chain and are NOT C2 infrastructure.
- **Zeroed Timestamp Clarification:** Stage 1's `TimeDateStamp = 0` (`1970-01-01 00:00:00 UTC`) is standard Go compiler output (not timestomping), whereas Stage 2's `TimeDateStamp = 0` in a native C/C++ PE with stripped Rich header reflects intentional header zeroing/sanitization.

---

## 2. Evasion

### Dynamically Observed in Sandbox
- **80 MiB Post-Signature Binary Padding (File Bloat):** Stage 1 appends exactly `83,886,080` bytes (80 MiB) of random high-entropy data (`7.99991` entropy) at `0x3a5388..0x53a5388` immediately after its 8,072-byte Authenticode `WIN_CERTIFICATE`, inflating the PE from 3.64 MiB to 83.65 MiB to evade AV/EDR and sandbox file-size limits (`04_decompiled/analyze_case.out`; `04_decompiled/deep_inspect.out`).
- **Self-Signed Authenticode Masquerading + Legitimate Timestamping:** Stage 1 embeds a self-signed code-signing certificate (`Quantum Motion`, serial `265A2D63F88331DF451D68297FE03633`) countersigned by `DigiCert SHA256 RSA4096 Timestamp Responder 2026 1` (`2026-12-31 13:21:20 UTC`) (`04_decompiled/stage1_cert.der`).
- **In-Memory PE Self-Replacement (Self-Hollowing):** Within ~180 ms of launch (`5:42:29.649 PM` to `5:42:29.834 PM`), Stage 1 decrypted its ~336 KiB high-entropy `.rdata` payload (`0x255600..0x2a9600`) and replaced its own main PE image inside PID 1940 at `0x145a30000` (`module_size: 0x98000`, `is_pe_replaced: 1`, `is_connected_to_peb: 1`, `mapped_file: ""`, all headers and entry point modified; `02_sandbox_raw/dumps/process_1940/scan_report.json:L25-L49`). No child process was spawned and no Stage 2 file touched disk.
- **ETW Blinding (11 Functions Patched with Saved Prologues):** Stage 2 dynamically resolved `kernel32!VirtualProtect` (`0x90540`) and patched **11 ETW functions** across `advapi32.dll` and `ntdll.dll`: `EventWrite`, `EventWriteEx`, `EventWriteTransfer`, `EventWriteString`, `EventWriteStartScenario`, `EventWriteEndScenario`, `EventRegister`, `EtwEventWriteFull`, `EtwEventWriteNoRegistration`, `NtTraceEvent`, and `NtTraceControl` (`02_sandbox_raw/dumps/process_1940/145a30000...imports.txt:L34-L50`; log string `  [etw] patches=%d` referenced at RVA `0x166d2`). Confirmed dynamically executed in PID 1940 memory: `.data[0x90430] == 1` (patched flag), `.data[0x90538] == 11` (`0x0b`, patch count), and original 8-byte prologues backed up at `.data[0x904b8..0x9050f]` (including `NtTraceEvent` syscall stub `4c 8b d1 b8 5e 00 00 00` and `NtTraceControl` `4c 8b d1 b8 c5 01 00 00`).
- **Dynamic API Resolution & Native `ntdll` Syscall Table:** Stage 2 dynamically resolves Win32/BCrypt/WinHTTP APIs and 35 native `ntdll.dll` `Nt*` functions (`NtClose` through `NtReleaseSemaphore`, decrypted at `.data[0x8d870..0x8db18]`, reconstructed in `145a30000...imports.txt:L76-L116`).
- **Active Antivirus / EDR Reconnaissance:** Stage 2 enumerated running processes (`CreateToolhelp32Snapshot`, `Process32FirstW`, `Process32NextW`) and loaded module prefixes for 10 AV vendors (`Avast`, `AVG`, `ESET`, `Trend Micro`, `Kaspersky`, `Windows Defender`, `Bitdefender`, `Norton`, `Malwarebytes`, `Dr.Web`; 32 process names plus 10 hooked-DLL prefixes `aswh`, `aswA`, `eamsi`, `eOPP`, `klhk`, `klfp`, `atcuf`, `symam`, `symef`, `tmmon`, all decrypted in RAM at `0x08d248..0x08d6e0`). In FLARE-VM it completed with `AV: none detected` (`0x08d304`).
- **Custom 10-Op Byte-Cipher String Obfuscation & `rdtsc` Junk Code:** Stage 2 encrypts 1,005 strings in `.rdata` (`0x3f020..0x469cf`) using a 28-byte descriptor table at `.data[0x4a090]` and opcode schedule at `.rdata[0x469d0]`, decrypted lazily via 3 polymorphic decryptors (`0x194b4`, `0x19724`, `0x199a0`) and 989 inline stubs. Only 130/1,005 strings decrypted on executed sandbox paths; all 1,005 were statically decrypted via `04_decompiled/decrypt_stage2_strings.py` with **130/130 exact byte-for-byte RAM verification**. Stage 2 `.text` also embeds 247 `rdtsc` instructions (used both for opaque timing/junk math and seeding the `xorshift32` PRNG at `0x27eda` / `.data[0x90f20]`) plus `kernel32!GetTickCount` (`0x883c8`).

### Static Capabilities — Unexecuted in Sandbox
- **`[Static Capability — Unexecuted in Sandbox]` Server-Gated Anti-VM & Anti-Analysis Suite (`antivm`):** Gated behind the C2 JSON config flag `antivm` (`04_decompiled/stage2_decrypted_strings.txt:[013]`), so it did not trigger when FakeNet blocked C2 configuration. When enabled (`=== Проверка среды ===`, `[365]`), it checks:
  - **CPUID / Hypervisor & CPU Brand (`[213]-[225]`, `[327]-[336]`):** `VMware`, `VBox`, `KVMKVM`, `Xen`, `prl` (Parallels), `TCGTCG` (`QEMU/TCG`), `Microsoft`, `Virtual CPU`, `AMD Athlon(tm) processor` (`Bochs/AMD`).
  - **VM Registry Keys & Values (`[226]-[265]`, `[357]-[362]`):** 18 registry keys (`HARDWARE\ACPI\{DSDT,FADT,RSDT}\VBOX__`, `Oracle\VirtualBox Guest Additions`, `VBoxGuest`/`VBoxMouse`/`VBoxService`/`VBoxSF`/`VBoxVideo`, `VMware Tools`, `vioscsi`/`viostor`/`VirtIO-FS`/`VirtioSerial`/`netkvm`/`BALLOON`, `Microsoft\Virtual Machine\Guest\Parameters`) and BIOS/Video/SCSI values (`SystemBiosVersion`, `VideoBiosVersion`, `SystemBiosDate == 06/23/99`, `SystemManufacturer == innotek`, `SystemProductName == VirtualBox`/`VMWARE`/`BOCHS`).
  - **VM Drivers, Files, Devices & Named Pipes (`[266]-[296]`, `[317]-[326]`, `[348]-[354]`):** 27 driver files in `System32\drivers` (`vmmouse.sys`, `vmci.sys`, `vmhgfs.sys`, `vm3dmp.sys`, `VBoxGuest.sys`, `viostor.sys`, etc.), 7 VirtualBox DLLs/EXEs (`vboxdisp.dll`, `vboxhook.dll`, `vboxservice.exe`, etc.), and 7 device/pipe paths (`\\.\HGFS`, `\\.\vmci`, `\\.\VBoxGuest`, `\\.\VBoxMiniRdrDN`, `\\.\pipe\VBoxTrayIPC`, etc.).
  - **SMBIOS, MAC OUI, Windows, Wine & Sleep-Patching (`[297]-[310]`, `[337]-[347]`):** SMBIOS hardware strings (`vbox`, `qemu`, `Bochs`, `Virtual Machine`, `VRTUAL`), `iphlpapi.dll` MAC prefix check (`%02x:%02x:%02x`), `VBoxTrayToolWndClass`, `wine_get_unix_file_name`, and `Sleep patched` timing check.
  - **VM & Analysis Process Blacklist (`[369]-[428]`):** 10 VM guest processes (`vmtoolsd.exe`, `vmwaretray.exe`, `VGAuthService.exe`, `vboxservice.exe`, `qemu-ga.exe`, `vdagent.exe`, etc.) and 30 debugger/reversing/monitoring tools (`ollydbg.exe`, `x64dbg.exe`, `windbg.exe`, `ida64.exe`, `procmon64.exe`, `wireshark.exe`, `fiddler.exe`, `processhacker.exe`, `frida.exe`, `httpdebugger.exe`, etc.). Detections report back to C2 (`среда: обнаружена — отправка отчёта`, `[366]`).
- **`[Static Capability — Unexecuted in Sandbox]` Parent-PID Spoofing (`explorer.exe`) & Earlybird Browser Spawning:** Spoofs `explorer.exe` as parent process (`[181]-[184]`, `[429]`, `[675]-[678]`) when spawning headless browsers for credential extraction.
- **`[Static Capability — Unexecuted in Sandbox]` Avast AV Evasion Branch:** Explicitly skips browser file copying if Avast is detected (`%s  %s: skip (Avast AV)%s`, `[581]-[582]`).
- **`[Static Capability — Unexecuted in Sandbox]` Uncrypted-Build MaaS Warning:** Contains `MessageBoxA` (`Warning`: `This is a VIRUS!!!! Do you want to run the file?\n\nTo remove the window, you must CRYPT FILE!`, `[489]-[490]`), suppressed when crypted.

---

## 3. Persistence

### Dynamically Observed in Sandbox
- **No Persistence Installed:** Zero registry `Run` keys, zero scheduled tasks, and zero startup shortcuts/files were added during detonation:
  - `02_sandbox_raw/reg_before.txt` and `02_sandbox_raw/reg_after.txt` are byte-identical (479 bytes; `diff` exit code `0`).
  - `02_sandbox_raw/tasks_before.txt` and `02_sandbox_raw/tasks_after.txt` are byte-identical (23,675 bytes; `diff` exit code `0`).
  - `02_sandbox_raw/persistence_diff.txt` is empty (0 bytes); `02_sandbox_raw/sandbox_meta.json` confirms `dropped_files_count: 0`.
  - Zero `RegSetValue` or `WriteFile` events occurred for PID 1940 in `02_sandbox_raw/procmon.csv`; all 144 `RegCreateKey` events were `REG_OPENED_EXISTING_KEY` from Windows TLS/Certificate/WinHTTP initialization (`Schannel`, `SystemCertificates`, `TenantRestrictions`).
- **Staging / Working Directory Created:** PID 1940 created directory `C:\ProgramData\f44963cf1` at `5:42:29.8417414 PM` (`02_sandbox_raw/procmon.csv:L134983`, `CreateFile`, `Disposition: Create`, `Options: Directory`, `SUCCESS`; string stored in Stage 2 `.data` at `0x0770b5` and `0x090550`). No files were written inside it before C2 check-in failed.

### Static Capabilities — Unexecuted in Sandbox
- **`[Static Capability — Unexecuted in Sandbox]` Single-Instance Mutex & Command-Line Guard:** Stage 2 resolves `ntdll!NtCreateMutant` (`0x08dac8`), `\BaseNamedObjects\` (`[501]`), and embeds build-specific mutex token `nm5ooebu1d` (`0x08bc00`, referenced at RVA `0x1342e`) with retry logic (`Another instance running, waiting (%d attempts)`, `Mutex acquired on attempt %d/%d`, `[491]-[493]`), plus a command-line substring guard `colosk3272` (`0x08bc68`).
- **`[Static Capability — Unexecuted in Sandbox]` Post-Exfiltration Directory Cleanup:** Contains `cmd.exe /c rmdir /s /q "%s"` (`[159]`) to remove temporary browser/staging directories (`cleanup udd: %s (skipped %d loader files)`, `[160]`).

---

## 4. Network / C2

### Multi-Slot Direct C2 + Dead-Drop Resolver Architecture (Dynamically Observed)
Stage 2 decrypts a 3-slot C2 table into `.data` starting at `0x075bb0` (stride `0x240` bytes per slot: `url[0x100]`, `sepword[0x40]`, `user_agent[0x100]`, populated by routine `0x0d2b0`) and executes a `Protocol v3` check-in loop via `winhttp.dll` (`02_sandbox_raw/procmon.csv:L135130`; `145a30000...imports.txt:L56-L69`):

1. **Direct C2 Check-In (Slot 0):** Because Slot 0 has an empty `sepword`, Stage 2 immediately posts directly to `hxxps://165[.]245[.]213[.]41/gate` over HTTPS (`POST`, `multipart/form-data`, `Chrome/158.0.0.0`).
2. **Dead-Drop Fetch & Direct-Gate Fallback (Slots 1–2):** When Slot 0 fails to return valid JSON, Stage 2 sends HTTPS `GET` to each dead-drop profile searching for delimiter (`sepword`) `huj0` (`0x075ef0`, `0x076130`) enclosing an active C2 domain (supporting AES-encrypted `ENC` domains derived from passphrase `Glasikprostik`, `[115]-[121]`, `[207]`). Because FakeNet-NG returned generic HTML without `huj0`, Stage 2 logged `Sepword not found, trying direct: %s` (`0x08b6c4`) and immediately appended `/gate`, sending an HTTPS `POST` directly to the dead-drop URL.

| Role / Slot | Defanged URL / IP / Domain | Observed Method & Volume | User-Agent | Evidence / Proof Chain |
| :--- | :--- | :--- | :--- | :--- |
| **Slot 0 — Primary Direct C2** | `hxxps://165[.]245[.]213[.]41/gate` (`165[.]245[.]213[.]41:443`) | **41x** `POST /gate` | `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36` | `02_sandbox_raw/fakenet/fakenet_err.log:L16,L44-L5318`; `http_20261231_174230.txt`; `02_sandbox_raw/procmon.csv:L138753` (41 TCP connects); `145a30000...exe` @ `0x075bb0` |
| **Slot 1 — Dead-Drop 1** | `hxxps://telegram[.]me/m37xs` (fallback `/m37xs/gate`) | **41x** `GET /m37xs` + **41x** `POST /m37xs/gate` | `Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:162.0) Gecko/20100101 Firefox/162.0` | `02_sandbox_raw/fakenet/fakenet_err.log:L100,L114-L5358`; `http_20261231_174309.txt`; `145a30000...exe` @ `0x075df0` |
| **Slot 2 — Dead-Drop 2** | `hxxps://steamcommunity[.]com/profiles/76561198580933218` (fallback `/profiles/76561198580933218/gate`) | **41x** `GET` + **41x** `POST .../gate` | `Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:162.0) Gecko/20100101 Firefox/162.0` | `02_sandbox_raw/fakenet/fakenet_err.log:L174,L179-L5397`; `http_20261231_174232.txt`; `145a30000...exe` @ `0x076030,0x076c30` |
| **Default Template Fallback C2** `[Static Capability — Unexecuted in Sandbox]` | `hxxps://ls[.]burneo189[.]org/by` | Unexecuted (builder default template) | `Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:162.0) Gecko/20100101 Firefox/162.0` | `04_decompiled/stage2_decrypted_strings.txt:[195]` (`0x08bb88`); default `build_id` `91034fce3dbff1ef03f402ee4425a9ca` (`[194]`, `0x08bb64`) |

### Observed HTTP Protocol Fingerprints & Beacon Cadence
- **Anomalous User-Agents & Multipart Boundary:** Uses futuristic browser versions (`Chrome/158.0.0.0` for Slot 0; `Firefox/162.0` for Slots 1–2) paired with a Chromium-style boundary `----WebKitFormBoundary[A-G]{16}` using exclusively uppercase characters `A`–`G` (e.g., `----WebKitFormBoundaryGGFGBEEBACFGAABD` in `http_20261231_174230.txt`; `----WebKitFormBoundaryBFEEGDEEAFBEFGAA` in `http_20261231_174232.txt`).
- **Observed Check-In Body (`Content-Length: 423`, `multipart/form-data`, field order randomly permuted via xorshift32):**
  - `build_id` = `7dc81a7eae7bd43fd67ba88ca322dfe5` (`145a30000...exe` @ `0x076bb0,0x077035`)
  - `hwid` = `ca8fc8dc8ecebb0bba1205f5efc80f4282af39c545cb8250cdecfe70728ded89` — verified exact `SHA-256` of sandbox `MachineGuid` `a5cf53f7-bc6c-4dfc-82e7-d88a76300ad4` (`02_sandbox_raw/procmon.csv:L134939`)
  - `format` = `json`
- **Beacon Cadence:** **41 complete retry rounds (205 HTTPS requests total, matching 205 ProcMon `TCP Connect` events: 41 to `165[.]245[.]213[.]41:443` + 164 to FakeNet sinkhole)** over **115 seconds** (`12/31/26 05:42:30 PM` to `05:44:25 PM`, `02_sandbox_raw/fakenet/fakenet_err.log:L44-L5397`), averaging **2.88 seconds per round** (range 1–5 s).
- **Cryptographic Material:** 32-byte AES-256-GCM key `4f8a2b1c9d3e7f6a0b5c1d8e2f9a4b7c6d3e0f1a2b5c8d9e0f1a2b3c4d5e6f7a` (`0x08bc74`, referenced at `0x1357e`, `ChainingModeGCM` @ `0x08b128`); dead-drop `ENC` domain key passphrase `Glasikprostik` (`0x08bc58`).
- **Exfiltration Form Fields `[Static Capability — Unexecuted in Sandbox]`:** Log upload uses `token`, `build_id`, `mode=lg`, `l` (`[084]-[088]`); file/data uploads use `file_name`, `file_data`, `file`, `mode`, `data`, `format=json` (`[201]-[205]`, `[364]`).

### False-Positive Disambiguation (Network)
- **FakeNet-NG Sinkhole IP Excluded:** `192[.]0[.]2[.]123:443` (164 `TCP Connect` events from PID 1940 starting at `02_sandbox_raw/procmon.csv:L165474`) is FakeNet-NG's RFC 5737 TEST-NET-1 redirect for resolved domains (`telegram[.]me`, `steamcommunity[.]com`), NOT a real C2 IP.
- **OS / Sandbox Background Telemetry Excluded:** `watson[.]events[.]data[.]microsoft[.]com` (`wermgr.exe`, 36 HTTP POSTs / 47 DNS), `mobile[.]events[.]data[.]microsoft[.]com` (`OneDrive.Sync.Service.exe`), `ecs[.]office[.]com`, `g[.]live[.]com` (`Microsoft BITS/7.8`), `ctldl[.]windowsupdate[.]com`, `clients[.]config[.]office[.]net`, `msedge[.]api[.]cdp[.]microsoft[.]com`, `c[.]pki[.]goog`, and `in-addr[.]arpa` PTR lookups from `Procmon64.exe` (`02_sandbox_raw/fakenet/fakenet_err.log`) are benign Windows/sandbox background traffic.

---

## 5. Capabilities & Post-Exploitation

### Dynamically Observed in Sandbox
- **Host HWID Generation:** Read `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid` (`a5cf53f7-bc6c-4dfc-82e7-d88a76300ad4`, `02_sandbox_raw/procmon.csv:L134939-L158646`) and computed its SHA-256 hash via `bcrypt.dll` (`SHA256`, `0x08b7fc`) to produce `hwid`.
- **Staging Setup, ETW Blinding, AV Recon & C2 Handshake:** Created `C:\ProgramData\f44963cf1`, patched 11 ETW functions, completed AV process/DLL enumeration (`AV: none detected`), and executed 41 retry rounds across direct IP C2 and both dead-drops awaiting server-pushed JSON tasking.

### Static Capabilities — Unexecuted in Sandbox
All 1,005 encrypted strings in Stage 2 were decrypted statically (`04_decompiled/stage2_decrypted_strings.txt`, verified 130/130 against RAM). Because FakeNet never returned valid C2 JSON configuration, the following modules did not execute in the sandbox:
- **`[Static Capability — Unexecuted in Sandbox]` Anthropic Claude Desktop & Claude Code OAuth/Session Theft (`[784]`, `[801]-[855]`):**
  - Targets local `Claude` and `Claude-Data` desktop profiles as well as `~/.claude.json` (`[806]-[816]`), reading `config.json`, `"oauthAccount"`, and `"emailAddress"`.
  - Decrypts Electron/Chromium `osCryptKey` (v10 DPAPI + BCrypt AES-GCM, `[822]-[824]`, `[851]`) to extract `"oauth:tokenCache"` entries (`api[.]anthropic[.]com:`, `acct:`, `token`, `refreshToken`, `expiresAt`, `rateLimitTier`, `subscriptionType`, `scopes`, `accountUuid`, `deviceUuid`, `orgUuid`, `[803]-[844]`), plus `Network\Network Persistent State` and `Local Storage\leveldb` (`[845]-[847]`), staging stolen credentials into `Soft\Claude\auth.json` (`[853]`).
- **`[Static Capability — Unexecuted in Sandbox]` Cursor AI IDE Token Theft (`[789]-[800]`):** Reads `Cursor\Local State` (`encrypted_key`) and queries `Cursor\User\globalStorage\state.vscdb` via `winsqlite3.dll` (`SELECT value FROM ItemTable WHERE key = '%s' LIMIT 1`, `cursorAuth/accessToken`, `cursor-safe-storage:v1:`) -> `Soft\Cursor\tokens.txt`.
- **`[Static Capability — Unexecuted in Sandbox]` Chromium v10 (`DPAPI`) & v20 App-Bound Encryption (`APPB`) Bypass (`[593]-[649]`, `[672]-[682]`):**
  - Enables `SeDebugPrivilege`, attaches to running browsers or spawns headless Chromium (`--no-first-run --disable-extensions --headless --disable-logging --log-level=3 --user-data-dir="%s" about:blank`, `[180]`, `[673]`) with spoofed `explorer.exe` parent PID.
  - Parses `Local State` `"encrypted_key"` (`DPAPI` v10 / `APPB` v20), then performs **process fork-scanning** (`NtCreateProcessEx`, `NtQueryVirtualMemory`, `NtReadVirtualMemory`) and **APC-based in-process decryption** (`NtOpenThread`, `NtQueueApcThreadEx`, `CryptUnprotectMemory` via `crypt32.dll`/`dpapi.dll`) to extract v20 master keys (`%s_key.txt`, `%s_v20.txt`).
- **`[Static Capability — Unexecuted in Sandbox]` Multi-Browser Credential, Cookie, History & Extension Theft (`[558]-[591]`, `[650]-[671]`):**
  - Harvests server-configured Chromium (`Login Data`, `Login Data For Account`, `Network\Cookies`, `History`, `Web Data`) and Firefox (`logins.json`, `key4.db`, `cookies.sqlite`, `places.sqlite`, `formhistory.sqlite`, `cert9.db`, `prefs.js`) stores, plus browser extensions (`Local Extension Settings`, `Sync Extension Settings`, `IndexedDB`, `chrome-extension_%s_0.indexeddb.leveldb`, `moz-extension+++...`).
  - Bypasses file locks via Windows Restart Manager (`rstrtmgr.dll`: `RmStartSession`, `RmRegisterResources`, `RmGetList`, `RmShutdown`, `[168]-[174]`), handle stealing (`NtDuplicateObject`), file mapping, and browser termination (`[files] killing browsers before copy...`, `[065]`).
- **`[Static Capability — Unexecuted in Sandbox]` Cryptocurrency Wallet Theft (`[007]`, `[049]`, `[056]`, `[661]`, `[1002]-[1004]`):** Server-configurable desktop and browser-extension wallet collection (`Wallet Rules`, `Wallets`, `Crypto: %d кошельков`) with handle-stealing fallback.
- **`[Static Capability — Unexecuted in Sandbox]` Cloud & Social Session/Token Theft:**
  - **Azure CLI / MSAL (`[011]`, `[547]-[557]`):** `.azure\{accessTokens.json, azureProfile.json, msal_token_cache.json, TokenCache.dat}` -> `Soft\Azure\...`.
  - **Discord (`[008]`, `[858]-[873]`):** Extracts & decrypts `dQw4w9WgXcQ` AES-GCM tokens from `discord`/`discordcanary`/`discordptb`, Chromium `Local Storage\leveldb`, and Firefox `storage\default\https+++discord[.]com\ls\data.sqlite` -> `Soft\Discord\tokens.txt`.
  - **Steam (`[010]`, `[874]-[897]`):** Queries `Software\Valve\Steam` (`SteamPath`/`InstallPath`), collects `loginusers.vdf`, `ssfn*`, `config.vdf`, `DialogConfig*.vdf`, `libraryfolders.vdf`, AND **scans `steam.exe` process memory** (`NtReadVirtualMemory`/`NtQueryVirtualMemory`) for JWT tokens (`eyAidHlwIjogIkpXVC`) -> `Soft\Steam\steam_tokens.txt`.
  - **Telegram Desktop & Web (`[009]`, `[899]-[922]`):** Steals `Telegram Desktop\tdata` (`key_datas`, `settingss`, `map*`) and extracts Telegram Web (`hxxps://web[.]telegram[.]org`) `auth_key` records (`account1`..`account9`) from Chromium profiles -> `Soft\Telegram\Web\tg_%s_%s_account%d.json`.
- **`[Static Capability — Unexecuted in Sandbox]` FTP/SSH Credential Theft (`[059]`, `[685]-[706]`):** Extracts base64 credentials from `FileZilla\recentservers.xml` and session credentials from `HKCU\Software\Martin Prikryl\WinSCP 2\Sessions` -> `passwords.txt`.
- **`[Static Capability — Unexecuted in Sandbox]` Configurable File Grabber (`[017]`, `[050]`, `[710]-[735]`):** Recursively collects files matching server masks/depth/size caps across `%DESKTOP%`, `%DOCUMENTS%`, `%DOWNLOADS%`, `%USERPROFILE%`, `%APPDATA%`, `%LOCALAPPDATA%`, `%PROGRAMFILES%`, `%PROGRAMDATA%`, `%RECENT%`, `%DRIVE_REMOVABLE%`, and `%DRIVE_FIXED%`, archiving into `.zip` and uploading via a multi-threaded worker pool (`Sending %lu files in %d threads`, `[540]-[546]`).
- **`[Static Capability — Unexecuted in Sandbox]` Host Profiling & Screen Capture (`[012]`, `[777]-[783]`, `[923]-[999]`):** Builds `information.txt` (`Work Dir: In memory`, OS/build, username, hostname, display resolution, CPU/cores/threads, RAM, GPU via `Class\{4d36e968-e325-11ce-bfc1-08002be10318}`, installed programs via `Uninstall`, detected AV) and captures `screenshot.jpg` via `gdi32.dll`/`gdiplus.dll`.
- **`[Static Capability — Unexecuted in Sandbox]` Dual Next-Stage Loaders (`Loader` & `MemLoader`, `[014]`, `[736]-[776]`):**
  - **URL Loader (`Loader`):** Downloads and executes remote `.exe`, `.dll` (`cmd /c start "" rundll32.exe "%s"`), or `.ps1` (`powershell.exe -ExecutionPolicy Bypass -WindowStyle Hidden -NoProfile -File "%s"`).
  - **Reflective In-Memory Loader (`MemLoader`):** Decrypts hex-encoded AES-256-GCM x64 PE payloads from C2 in memory, reflectively maps x64 DLLs (resolving imports, invoking `DllMain`, optionally running an exported function in a thread), or drops/launches EXEs.

---

## 6. Detection & MITRE ATT&CK

### MITRE ATT&CK Mapping

| Tactic | Technique ID | Official Technique Name | Status & Evidence |
| :--- | :--- | :--- | :--- |
| Defense Evasion | `T1027.001` | Obfuscated Files or Information: Binary Padding | **Dynamic/Static:** Exact 80 MiB (`83,886,080` B) random padding appended after Authenticode cert (`01_static/...` @ `0x3a5388..0x53a5388`) |
| Defense Evasion | `T1027.002` | Obfuscated Files or Information: Software Packing | **Dynamic:** Go `1.24.1` crypter (`01_static/...`) unpacks Stage 2 (`145a30000...exe`) from ~336 KiB encrypted `.rdata` blob (`0x255600..0x2a9600`) |
| Defense Evasion | `T1027.007` | Obfuscated Files or Information: Dynamic API Resolution | **Dynamic:** Stage 2 dynamically resolves Win32/BCrypt/WinHTTP APIs and 35 native `ntdll` `Nt*` functions (`145a30000...imports.txt`) |
| Defense Evasion | `T1027` | Obfuscated Files or Information | **Dynamic:** Stage 2 encrypts 1,005 strings via 10-op byte cipher (`0x4a090`, `0x194b4`/`0x19724`/`0x199a0`) + 247 `rdtsc` junk/PRNG ops |
| Defense Evasion | `T1055.012` | Process Injection: Process Hollowing | **Dynamic:** Stage 1 replaces its own PE image in PID 1940 (`is_pe_replaced: 1`, `mapped_file: ""`, `02_sandbox_raw/dumps/process_1940/scan_report.json`) |
| Defense Evasion | `T1553.002` | Subvert Trust Controls: Code Signing | **Dynamic/Static:** Self-signed `Quantum Motion` cert countersigned by DigiCert RFC 3161 TSA (`04_decompiled/stage1_cert.der`) |
| Defense Evasion | `T1562.006` | Impair Defenses: Indicator Blocking | **Dynamic:** Stage 2 patches 11 ETW functions in `advapi32.dll`/`ntdll.dll` (`.data[0x90430]=1`, `.data[0x90538]=11`, saved prologues `0x904b8..0x9050f`) |
| Discovery | `T1518.001` | Software Discovery: Security Software Discovery | **Dynamic:** Enumerates 32 AV processes and 10 hooked AV DLL prefixes across 10 vendors (`0x08d248..0x08d6e0`, `AV: none detected`) |
| Discovery | `T1082` | System Information Discovery | **Dynamic:** Queries `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid` (`procmon.csv:L134939`); `[Static Capability — Unexecuted in Sandbox]` full hardware/OS/software inventory (`[923]-[999]`) |
| Defense Evasion | `T1497.001` | Virtualization/Sandbox Evasion: System Checks | `[Static Capability — Unexecuted in Sandbox]` Server-gated `antivm` suite (CPUID, 18 VM reg keys, 27 drivers, 7 pipes/devices, SMBIOS, MAC OUI, 40 VM/tool processes; `[213]-[428]`) |
| Defense Evasion | `T1497.003` | Virtualization/Sandbox Evasion: Time Based Evasion | **Dynamic/Static:** `GetTickCount` (`0x883c8`), 247 `rdtsc` calls, and `[Static Capability — Unexecuted in Sandbox]` `Sleep patched` check (`[345]-[346]`) |
| Defense Evasion | `T1134.004` | Access Token Manipulation: Parent PID Spoofing | `[Static Capability — Unexecuted in Sandbox]` Spoofs `explorer.exe` parent PID when launching headless Chromium (`[181]-[184]`, `[675]-[678]`) |
| Command and Control | `T1102.001` | Web Service: Dead Drop Resolver | **Dynamic:** Polls `hxxps://telegram[.]me/m37xs` and `hxxps://steamcommunity[.]com/profiles/76561198580933218` for `huj0`-delimited C2 (`fakenet_err.log:L100-L5397`) |
| Command and Control | `T1071.001` | Application Layer Protocol: Web Protocols | **Dynamic:** 41x HTTPS `POST /gate` to `165[.]245[.]213[.]41:443` + 164x HTTPS dead-drop/fallback requests (`fakenet_err.log`) |
| Command and Control | `T1573.001` | Encrypted Channel: Symmetric Cryptography | **Dynamic/Static:** AES-256-GCM (`ChainingModeGCM` @ `0x08b128`, 32-byte key @ `0x08bc74`) for C2/MemLoader and `Glasikprostik` dead-drop decryption |
| Credential Access | `T1555.003` | Credentials from Password Stores: Credentials from Web Browsers | `[Static Capability — Unexecuted in Sandbox]` Chromium v10/v20 (`APPB` fork-scan + APC `CryptUnprotectMemory`) & Firefox credential theft (`[558]-[649]`) |
| Credential Access | `T1539` | Steal Web Session Cookie | `[Static Capability — Unexecuted in Sandbox]` Chromium `Network\Cookies`, Firefox `cookies.sqlite`, Telegram Web `auth_key` (`[562]-[570]`, `[906]-[922]`) |
| Credential Access | `T1528` | Steal Application Access Token | `[Static Capability — Unexecuted in Sandbox]` Anthropic Claude Desktop/Code OAuth (`oauth:tokenCache`, `Soft\Claude\auth.json`), Cursor AI (`state.vscdb`), Azure CLI/MSAL, Discord, and Steam `steam.exe` RAM JWT (`[547]-[557]`, `[784]-[897]`) |
| Credential Access | `T1552.001` | Unsecured Credentials: Credentials In Files | `[Static Capability — Unexecuted in Sandbox]` `FileZilla\recentservers.xml`, `~/.claude.json`, `.azure\*`, crypto wallets (`[547]-[557]`, `[685]-[698]`, `[815]`) |
| Credential Access | `T1552.002` | Unsecured Credentials: Credentials in Registry | `[Static Capability — Unexecuted in Sandbox]` `HKCU\Software\Martin Prikryl\WinSCP 2\Sessions` (`[702]-[706]`) |
| Collection | `T1005` | Data from Local System | `[Static Capability — Unexecuted in Sandbox]` Configurable recursive file grabber across user/system/removable drives (`[710]-[735]`) |
| Collection | `T1113` | Screen Capture | `[Static Capability — Unexecuted in Sandbox]` Captures `screenshot.jpg` via `gdi32.dll`/`gdiplus.dll` (`[777]-[783]`) |
| Collection | `T1560` | Archive Collected Data | `[Static Capability — Unexecuted in Sandbox]` Compresses staged files into `.zip` archives (`[540]`, `[544]`) |
| Command and Control | `T1105` | Ingress Tool Transfer | `[Static Capability — Unexecuted in Sandbox]` Remote `Loader` (`.exe`/`.dll`/`.ps1`) and reflective `MemLoader` (`[736]-[776]`) |

### Sigma / EDR & Network Hunting Notes
- **Network Signatures (High-Confidence):**
  - Alert on outbound HTTPS/HTTP `POST` to `/gate` (especially to raw IPv4 hosts like `165[.]245[.]213[.]41`) or `/m37xs/gate` / `/profiles/*/gate` carrying `Content-Type: multipart/form-data; boundary=----WebKitFormBoundary[A-G]{16}` paired with `Firefox/162.0` or `Chrome/158.0.0.0`, `Content-Length: 423`, and form fields `build_id`, `hwid` (64-hex), `format=json`.
  - Hunt for non-browser processes querying `telegram[.]me/m37xs` or `steamcommunity[.]com/profiles/76561198580933218`.
- **Endpoint / EDR Hunting:**
  - Alert on unsigned or self-signed PE files > 50 MiB with trailing high-entropy padding past `IMAGE_DIRECTORY_ENTRY_SECURITY` that perform in-memory PE self-replacement (`is_pe_replaced` / unmapped main module) and patch `ntdll!NtTraceEvent` / `advapi32!EventWrite` via `VirtualProtect`.
  - Alert on non-browser processes creating random 9–11 char hex directories under `C:\ProgramData\<hex>` (e.g., `C:\ProgramData\f44963cf1`), querying `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid`, and accessing `~/.claude.json`, `%APPDATA%\Claude\config.json`, `%APPDATA%\Cursor\User\globalStorage\state.vscdb`, or spawning headless Chromium with spoofed `explorer.exe` parent PID.
- **Actionable IOCs to Block:**
  - **Stage 1 SHA-256:** `603b7bddeae04a6ae290d018c6ab9499e58666079c7f87f1ee354068700a84af`
  - **Stage 2 SHA-256 (Pass 1 / Pass 2):** `e6429fe1ef612af4e28d78313c8ac7f273b8ba36f17c5d236be1e1056919cb47` / `65290de48f7c29996ac2257c81850bf9a3014c57fb32c6cf5854416ae2baf3ef`
  - **Self-Signed Cert SHA-256 (`Quantum Motion`):** `E7:1E:00:67:34:A2:76:0E:94:D7:C4:62:19:E0:2D:5A:01:E1:C0:35:8B:D6:DD:6E:E8:F5:F4:CD:BB:3F:E4:C8`
  - **Primary Direct C2:** `165[.]245[.]213[.]41` (`hxxps://165[.]245[.]213[.]41/gate`)
  - **Dead-Drop URLs:** `hxxps://telegram[.]me/m37xs`, `hxxps://steamcommunity[.]com/profiles/76561198580933218`
  - **Template Fallback C2:** `hxxps://ls[.]burneo189[.]org/by` (`ls[.]burneo189[.]org`)
  - **Host Artifacts:** `C:\ProgramData\f44963cf1`, mutex token `nm5ooebu1d`

### YARA Detection Summary
- **Rule File:** `protocolv3_stealer.yar`
- **Rules Included:**
  1. `Win64_Infostealer_ProtocolV3_Unpacked_Stage2` — High-confidence family-level detection for unpacked x64 Protocol v3 Infostealer v4.9 images (matches both pre-decryption and runtime RAM dumps via wildcarded 10-op cipher engine bytecode + lazy decrypt stubs, OR >= 4 runtime protocol/ETW/dead-drop markers).
  2. `Win64_Crypter_GoReflective_ProtocolV3_Stage1` — Hunting rule for padded or unpadded Stage 1 self-signed Go x64 Windows GUI reflective crypters delivering Protocol v3 Infostealer (validated with 0 hits on `benign_corpus/`).
