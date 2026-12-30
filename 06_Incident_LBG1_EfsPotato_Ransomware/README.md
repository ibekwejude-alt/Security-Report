# Malware Triage Scorecard

- **Case ID:** `case_90709248ff8bd3908ca41245d357e42dc2b39344562d188d2ff889f52a0fc41a`
- **Triage Date:** `2026-12-30`
- **Analyst:** Jude Ibekwe
- **Classification:** Multi-Stage .NET AMSI-Bypass Loader (`st_ef64_d01`) → Weaponized EfsPotato LPE (`EfsPotato20E`) → SGN-Encoded Reflective Custom AES-256-GCM Ransomware (LockBit 3.0-Themed / `InternalTool2M` / `LBG1W64`)

---

## 1. Identity

### Primary Static Sample (Stage 1 — Disk Artifact)
| Attribute | Value | Proof / Source |
| :--- | :--- | :--- |
| **File Path** | `01_static/90709248ff8bd3908ca41245d357e42dc2b39344562d188d2ff889f52a0fc41a.exe` | `03_parsed_intel/summary.txt:L3-L11` |
| **Size** | `711,168` bytes | `03_parsed_intel/summary.txt:L4` |
| **SHA-256** | `90709248ff8bd3908ca41245d357e42dc2b39344562d188d2ff889f52a0fc41a` | `sha256sum` / `03_parsed_intel/summary.txt:L5` |
| **MD5** | `aa1af349f3de4b4f992061429493d3ef` | `md5sum` / `04_decompiled/analyze_pe_stages.py` |
| **Imphash** | `None` (0 native IAT entries; pure x64 .NET PE32+ executable using P/Invoke `ImplMap` for `kernel32.dll`) | `03_parsed_intel/summary.txt:L11`, `04_decompiled/stage1.il:L99-L115` |
| **File Type** | PE32+ executable (console), x86-64 Mono/.NET Framework 4.0 assembly, 2 sections | `file`, `04_decompiled/stage1.il:L1-L24` |
| **Compile Timestamp** | `2026-04-11 02:26:30 UTC` (`0x69D9B156` / `1775874390`) — predates Stage 2 (`2026-12-23`) and Stage 4 (`2026-12-22`), consistent with Roslyn deterministic build timestamp hashing (`RefSafetyRulesAttribute` present) rather than manual timestomping | `04_decompiled/analyze_pe_stages.py`, `04_decompiled/stage1.il:L31-L86` |
| **Sections** | `.text` (`VA=0x2000`, `RawSize=709,120`, Entropy `7.133/8.0` — inflated by XOR-encrypted `encdat` resource), `.rsrc` (`VA=0xB0000`, `RawSize=1,536`, Entropy `3.759/8.0`) | `03_parsed_intel/summary.txt:L8-L9` |
| **Authenticode** | Absent (`pe.number_of_signatures == 0`) | `03_parsed_intel/summary.txt:L11` |
| **VersionInfo & Assembly** | `OriginalFilename`: `st_ef64_d01.exe`, `InternalName`: `st_ef64_d01.exe`, `FileVersion`: `0.0.0.0`, `ProductVersion`: `0.0.0.0`, `Assembly Version`: `0.0.0.0`, Module GUID `{00522EC5-A533-4503-BB81-E3C00C7815DA}` | `03_parsed_intel/static_strings.txt:L11`, `04_decompiled/stage1.il:L11-L29` |
| **Compiler / Obfuscator** | C# / Roslyn (.NET Framework 4.0), randomized top-level class names (`RvMCpbJSpI`, `ZAbrVqquUA`, `NYKiolzetO`, `MRXOLxnnZC`), single-byte XOR (`0xE0` / `0x7A`) byte-array string/patch obfuscation, 64-byte repeating-key XOR resource encryption | `04_decompiled/stage1.il:L89-L801` |
| **Embedded Resources** | Managed resource `encdat` (`702,976` bytes, offset `0` in manifest resource stream) | `04_decompiled/stage1.il:L25-L27`, `monodis --mresources` |
| **PDB Path** | None present | `04_decompiled/analyze_pe_stages.py` |

### Multi-Stage Unpacking & Payload Extraction Chain (Statically Decrypted into `04_decompiled/`)
| Stage | Artifact / Internal Name | Type & Arch | Size (Bytes) | SHA-256 / MD5 | Imphash | Compile Timestamp (UTC) | Role & Wrapping Mechanism |
| :--- | :--- | :--- | ---: | :--- | :--- | :--- | :--- |
| **Stage 1** | `01_static/90709248...exe` (`st_ef64_d01.exe`) | PE32+ .NET 4.0 Console (x64) | 711,168 | `90709248ff8bd3908ca41245d357e42dc2b39344562d188d2ff889f52a0fc41a` / `aa1af349f3de4b4f992061429493d3ef` | `None` (0 native IAT) | `2026-04-11 02:26:30` (Roslyn) | AMSI-patching .NET stub; decrypts `encdat` via 64-byte Base64 XOR key & reflectively loads Stage 2 (`Assembly.Load`) |
| **Stage 2** | `04_decompiled/stage2_decrypted.bin` (`EfsPotato20E.exe`) | PE32+ .NET 2.0 Console (x64) | 702,976 | `6a4bc517db1e9e12438f5909ef4546a52db2a676d6bb0fe80f8fdc03ab4e01a3` / `f797faf41c1745c315d39329ecbb3146` | `None` (0 native IAT; 21 P/Invokes) | `2026-12-23 10:40:51` | Weaponized EfsPotato LPE (`Zcg.Exploits.Local.EfsPotato`, `EfsrTiny`, `SysLogger`, `ShellcodeData`); Base64-decodes & injects Stage 3 |
| **Stage 3** | `04_decompiled/stage3_shellcode.bin` (`Windows64.bin`) | Raw x64 Shellcode (SGN-encoded) | 254,706 | `0e677cbc76bf7a56a48153410ae2a8c1abc8ca55455dca7c661906f36676a258` / `538c9a31e7f899faba1d0fa72e78df83` | N/A | N/A | SGN (Shikata Ga Nai x64) polymorphic stub (`0x3e2c6` decodes `0x9..0x18`; backward additive-feedback XOR loop `dil=0x33`, `rcx=0x3e29e`) |
| **Stage 3b** | `04_decompiled/stage3_decoded_payload.bin` | Raw x64 Reflective PE Wrapper | 254,622 | `80810b2b439199f0d8c229b815451d1d5ed2ccef81450c238a19d693f150fb79` / `13d68897e6b0fd879f3a36c95d15059b` | N/A | N/A | 10-byte bootstrap (`4d 89 e4 eb 00 e8 00 e0 03 00`) invoking trailing 660-byte reflective PE loader (`0x3e00a`) on virtual-mapped Stage 4 PE at `0x0a` |
| **Stage 4** | `04_decompiled/stage3_carved_pe.bin` (`InternalTool2M.exe`) | Native PE32+ GUI x64 (MSVC C++, Virtual-Mapped) | 253,952 | `198e76d5b0c94c1124cabca158cbeab766b18ba2c07adec033f6c94f12699fe5` / `acc402144c19bab177e097575f24c1e1` | `b2546cc6b3f9ce4e9856d6ab841b7434` (7 DLLs, 160 funcs) | `2026-12-22 15:38:54` | Custom AES-256-GCM + RSA-2048 ransomware (`InternalTool2M.exe`, exports `Run` & `Start`, tag `LBG1W64`, LockBit 3.0-themed note `LOCKBIT-README.md`) |

### Sandbox Memory Dumps — False-Positive Disambiguation
- **`02_sandbox_raw/dumps/process_5288/7df4156[b-e]1000.shc` (4 × 4,096-byte files) — RULED OUT AS FALSE POSITIVE:**
  - All four dumps belong to `C:\Windows\explorer.exe` (PID 5288) and were already flagged by HollowsHunter Pass 1 at `11:31:05` (`02_sandbox_raw/dumps/summary.json:L1-L40`, `02_sandbox_raw/hh_pass1_out.log:L138-L148`) — **4 seconds before** the sample process (PID 7032) even started at `11:31:09.374` (`02_sandbox_raw/procmon.csv:L124893`).
  - Disassembly confirms every dump begins with the standard Windows Direct2D/WARP software rasterizer JIT prologue (`55 41 57 41 56 41 55 41 54 57 56 53` — `push rbp; push r15..r12; push rdi; push rsi; push rbx`). None contain malicious code or relate to the sample.
  - Note also that HollowsHunter Pass 1 (`11:31:44`, `02_sandbox_raw/hh_pass1_out.log:L278-L279`) reported `[!] Could not access: 7032` for the sample process, and Stage 2 never reached shellcode injection in the sandbox, so no malicious Stage 2/3/4 memory dumps were carved dynamically.

### Conservative Family Attribution
- **Attribution:** **Custom LockBit 3.0-Themed AES-256-GCM Ransomware (`InternalTool2M` / `LBG1W64`)** packaged with a custom **.NET AMSI-bypass loader (`st_ef64_d01`)** and **weaponized EfsPotato (`EfsPotato20E`)** privilege-escalation injector.
- **Why this is NOT authentic LockBit 3.0 (LockBit Black):** While the ransom note displays `LOCKBIT 3.0 :: INCIDENT NOTICE`, drops `LOCKBIT-README.md`, and appends `.lockbit`, authentic LockBit 3.0 uses Salsa20/AES-CBC, drops `<id>.README.txt`, and uses heavily packed/anti-debug native stubs. By contrast, Stage 4 (`InternalTool2M.exe`) is an un-obfuscated MSVC C++ binary (Rich Header `0xbf2ad062`, exports `Run`/`Start`, debug strings `tool_enter`, `ntdll_ready`, `prepare_done`, `kill1_done..kill3_done`, `--selftest`, `IT_FORCE_SOFT_GCM`) implementing CNG/software **AES-256-GCM** + RSA-2048 (`LBG1` magic) with explicit targeting of Chinese AV **Qihoo 360** and IIS/ASP.NET webshell environments (`System.Web.HttpRuntime.CodegenDir` in `SysLogger`).

---

## 2. Evasion

### Dynamically Observed in Sandbox
- **AMSI In-Memory Patching (`T1562.001`):**
  - Stage 1 (`RvMCpbJSpI::OBjRDnjYRm`, `04_decompiled/stage1.il:L187-L303`) XOR-decodes `amsi.dll` (`D_000af028 ^ 0xE0`) and `AmsiScanBuffer` (`D_000af018 ^ 0xE0`), resolves the function via P/Invoke `LoadLibraryA` + `GetProcAddress`, marks 8 bytes `PAGE_EXECUTE_READWRITE` (`0x40`) via `VirtualProtect`, XOR-decodes 6 patch bytes (`D_000af050 ^ 0x7A` → `B8 57 00 07 80 C3`, i.e., `mov eax, 0x80070057; ret` returning `E_INVALIDARG`), copies them with `Marshal.Copy`, and restores protection.
  - **Dynamic Confirmation:** `02_sandbox_raw/procmon.csv:L141127` (`11:31:09.904`) shows PID 7032 loading `C:\Windows\System32\amsi.dll`, immediately followed at `L141159` (`11:31:09.907`) by a 59-byte write to `C:\Users\Public\system.txt` matching the exact length of `<timestamp> [Stub] [PID 7032] [AMSI_PATCH_OK]\r\n`.
- **XOR Resource Encryption & Reflective .NET Loading (`T1027.009`, `T1620`):**
  - Stage 1 extracts managed resource `encdat`, XOR-decrypts it in memory with the 64-byte repeating key Base64-decoded from `gjoaS/XY6wlDy56pDKXmGeW6X88D8XAdYAa2r+UweIteJFwC3Qlz4niNa20xMCoSOL2vtWm4Mb0hkwQzzqsKHw==` (`04_decompiled/stage1.il:L384-L426`), and loads Stage 2 purely in memory via `Assembly.Load(byte[])` without dropping `EfsPotato20E.exe` to disk (`02_sandbox_raw/procmon.csv:L141344-L141431`, `L141372` `wldp.dll` load, `L141404` `HKLM\Software\Microsoft\AMSI\Providers` query).
- **Refutation of Automated Sleep-Evasion False Positive (`03_parsed_intel/summary.txt:L38`):**
  - The automated parser flagged `Suspected Sleep Evasion (60.6s active, 0 sockets, exited after stall) [T1497.003]`. **Static + ProcMon correlation disproves this:** neither Stage 1 nor Stage 2 contains any `Sleep` or anti-sandbox timing checks. The 60.6-second runtime (`11:31:09.374` to `11:32:10.007`) resulted strictly from: (1) Stage 2's 5-pipe EfsPotato loop timing out 3,000 ms per pipe (`5 × 3s = 15.1s`, `11:31:09.954`–`11:31:25.055`) because `\\localhost\pipe\*` returned `BAD NETWORK PATH` (`02_sandbox_raw/procmon.csv:L687261-L687271`), followed by (2) ~45 seconds of CLR shutdown waiting for the 5 blocked background `RpcThread` instances (`TIDs 1920, 6764, 2688, 6152, 1048`) to exit simultaneously at `11:32:10.006` (`02_sandbox_raw/procmon.csv:L687494`, `L1521835-L1521886`).

### Static Capabilities (Unexecuted in Sandbox)
- **Process Injection (`T1055`) `[Static Capability — Unexecuted in Sandbox]`:**
  - Stage 2 (`EfsPotato::RunInjectionChain` / `InjectShellcode`, `04_decompiled/stage2.il:L288-L668`, `L1657-L1687`) iterates through `DefaultTargetProcessNames = ["lsass", "winlogon", "LogonUI", "explorer"]` and injects Stage 3 shellcode using `OpenProcess(PROCESS_ALL_ACCESS)` → `VirtualAllocEx(MEM_COMMIT|MEM_RESERVE, PAGE_EXECUTE_READWRITE)` → `WriteProcessMemory` → `CreateRemoteThread`, falling back to `InjectSelf` (`VirtualAlloc(RWX)` + `CreateThread`) if all remote targets fail.
- **SGN Polymorphic Shellcode Encoding & Custom Reflective PE Loader (`T1027`, `T1620`) `[Static Capability — Unexecuted in Sandbox]`:**
  - Stage 3 (`Windows64.bin`) is encoded with the x64 SGN (`Shikata Ga Nai`) polymorphic encoder: a trailing decoder at `0x3e2c6` modifies 4 dwords at `0x9..0x18` (`add`, `rol`, `xor`, `not`), exposing the backward additive-feedback XOR loop (`dil=0x33`, `rcx=0x3e29e`), which unpacks a 660-byte custom reflective loader (`0x3e00a`) that maps and invokes `InternalTool2M.exe`.
- **Windows Defender Exclusion Tampering (`T1562.001`) `[Static Capability — Unexecuted in Sandbox]`:**
  - Stage 4 contains WMI (`ole32.dll`/`OLEAUT32.dll` COM) and registry indicators targeting Windows Defender exclusions: `root\Microsoft\Windows\Defender`, `MSFT_MpPreference`, `ExclusionPath`, `SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths`, `SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Paths` (`04_decompiled/stage3_wide_strings.txt:L113-L118`).
- **Qihoo 360 AV Process, Service & Minifilter Neutralization (`T1562.001`) `[Static Capability — Unexecuted in Sandbox]`:**
  - Stage 4 dynamically resolves `NtOpenProcess`, `NtSuspendProcess`, `NtTerminateProcess`, `NtSuspendThread`, `NtUnloadDriver` from `ntdll.dll` and `FilterUnload` from `fltlib.dll` (`04_decompiled/stage3_ascii_strings.txt:L621-L625`, `L685-L699`; `04_decompiled/stage3_wide_strings.txt:L231`) to kill/unload Qihoo 360 components: processes `360sd`, `360tray.exe`, `360safe.exe`, `zhudongfangyu.exe`, `360rp`, `360huabao`, `360softmgr`, `360doctor`, `360leak`, `qhsafe`, `qhactive`, `qhwatch`, `safemon.exe`, `deepscan.exe`; services/drivers/minifilters `QHWatchdog`, `QHSafe`, `ZhuDongFangYu`, `360SD`, `360sdsvc`, `360Safe`, `360Tray`, `360fsflt`, `360SelfProtect`, `QHActiveDefense`, `360SelfProtection`, `360AvFlt`, `360Box64`, `360sdFlt` (`04_decompiled/stage3_wide_strings.txt:L197-L236`).
- **Windows Event Log Clearing (`T1070.001`) `[Static Capability — Unexecuted in Sandbox]`:**
  - Stage 4 imports `OpenEventLogW`/`ClearEventLogW`/`CloseEventLog` (`ADVAPI32.dll`) and embeds `wevtutil.exe` commands clearing 15 named logs (`Application`, `System`, `Security`, `Setup`, `Windows PowerShell`, `PowerShell/Operational`, `TaskScheduler/Operational`, `WMI-Activity/Operational`, `Sysmon/Operational`, `Windows Defender/Operational`, `Windows Defender/WHC`, `RdpCoreTS/Operational`, `TerminalServices-LocalSessionManager/Operational`, `Winlogon/Operational`, `NetworkProfile/Operational`, `ForwardedEvents`) plus full log enumeration via `cmd.exe /c wevtutil.exe el > "C:\Users\Public\elst.txt"` (`04_decompiled/stage3_wide_strings.txt:L166-L189`).
- **Clean Thread Exit & In-Memory Key Zeroing `[Static Capability — Unexecuted in Sandbox]`:**
  - Export `Start` (`RVA 0xB870`) calls `0x3BA0` which resolves `ntdll.dll!RtlExitUserThread` so that when injected into `lsass`/`winlogon`/`explorer`, only the injected thread exits without crashing the host process. Worker `0x8D30` (`0x8D3B–0x8D65`) and `0xA665–0xA67E` zero key material buffers (`0x38080`, `0x380A0`, `0x380D0`) after completion.
- **Anti-Debug / Anti-VM / Geo-Fencing Assessment & False-Positive Disambiguation:**
  - `IsDebuggerPresent` in Stage 4's IAT is standard MSVC CRT exception/fast-fail boilerplate; no custom anti-VM or anti-sandbox checks exist in any stage.
  - **MSVC/UCRT Locale Table Ruled Out as Geo-Fencing:** `04_decompiled/stage3_wide_strings.txt:L289-L627` contains ~250 locale identifiers (`ja-JP`, `zh-CN`, `ru-RU`, `uk-UA`, `be-BY`, etc.). These are standard statically linked MSVC/UCRT runtime locale tables, **not** ransomware geo-fencing; Stage 4 does not import or call `GetUserDefaultUILanguage`, `GetSystemDefaultUILanguage`, or `GetKeyboardLayoutList`.

---

## 3. Persistence

### Dynamically Observed in Sandbox
- **Registry Run Keys / Scheduled Tasks / Startup Shortcuts:** **None created.**
  - `02_sandbox_raw/reg_before.txt` and `02_sandbox_raw/reg_after.txt` are byte-for-byte identical (6 lines; only baseline FLARE-VM entries `ZoomIt`, `SecurityHealth`, `VMware User Process`, `BinDiffPerUserSetup`).
  - `02_sandbox_raw/tasks_before.txt` and `02_sandbox_raw/tasks_after.txt` are identical (211 lines).
  - `02_sandbox_raw/persistence_diff.txt` is 0 bytes.
  - The single `RegSetValue` event associated with PID 7032 (`02_sandbox_raw/procmon.csv:L1521861`, `HKLM\System\CurrentControlSet\Services\bam\State\UserSettings\S-1-5-21-...`) is standard Windows Background Activity Moderator (BAM) OS execution tracking, not malware persistence.
- **Dynamic Disk Staging / Operational Log Artifact:**
  - PID 7032 created and appended to `C:\Users\Public\system.txt` across 35 `WriteFile` operations (`02_sandbox_raw/procmon.csv:L140932-L687184`, final size `3,093` bytes), recording Stage 1 stub markers, Stage 2 redirected console output, and `SysLogger` failure entries.

### Static Artifacts, Staging Paths & Execution Guards `[Static Capability — Unexecuted in Sandbox]`
- **No Traditional Persistence:** None of Stages 1–4 implement Run keys, scheduled tasks, services, or Startup shortcuts — consistent with an interactive post-exploitation / IIS webshell LPE-to-ransomware deployment tool.
- **Logging & Temporary File Paths:**
  - Stage 1 log path: `C:\Users\Public\system.txt` (`D_000af030 ^ 0xE0`, `04_decompiled/stage1.il:L164-L169`, `L796-L798`).
  - Stage 2 `SysLogger::ResolvePath()` priority order (`04_decompiled/stage2.il:L2925-L3031`): (1) `System.Web.HttpRuntime.CodegenDir + "\sys.txt"` (specifically engineered for ASP.NET/IIS worker processes), (2) `C:\Users\Public\system.txt`, (3) `%TEMP%\sys.txt`.
  - Stage 4 debug/staging paths (`04_decompiled/stage3_wide_strings.txt:L106-L111`, `L186`, `L243-L253`): probes `C:\inetpub\`, `C:\ProgramData\`, `C:\Users\Public\`, `C:\Windows\` for `%lsit_dbg.txt`; writes `C:\Users\Public\elst.txt` (event log list), `C:\Users\Public\%ls.txt`, `C:\Users\Public\lbg1_selftest.txt` (when `--selftest` passed), and runtime marker `C:\Users\Public\two` (created via `CreateFileW` at `RVA 0x4753`, deleted via `DeleteFileW` upon completion at `RVA 0xA68C`).
- **Mutex / Singleton / Idempotency Guards:**
  - No named Windows mutex (`CreateMutexW`) is used. Instead, Stage 4 (`RVA 0x3AE0–0x3B11`) enforces idempotency by checking `GetFileAttributesW(L"C:\\LOCKBIT-README.md")` (exiting immediately if the note already exists) combined with an in-process atomic `lock cmpxchg` singleton flag at `RVA 0x382DC`.

---

## 4. Network / C2

### Dynamically Observed in Sandbox
- **Sample Network Activity:** **Zero sockets / zero network connections** initiated by PID 7032 (`02_sandbox_raw/procmon.csv`: 0 `TCP*`/`UDP*` operations; `03_parsed_intel/summary.txt:L56-L57`).
- **FakeNet-NG & Windows OS Background Traffic — False-Positive Disambiguation:**
  - All traffic captured in `02_sandbox_raw/fakenet/packets_20261230_113107.pcap` and `02_sandbox_raw/fakenet/http_20261230_*.txt` was verified via `tshark` and HTTP header inspection as benign Windows OS / Microsoft Edge / Office telemetry and FakeNet-NG sinkhole responses — **not** sample C2:
    - Sinkhole / local IPs: `192[.]0[.]2[.]123` (FakeNet-NG RFC 5737 TEST-NET-1 sinkhole), `192[.]168[.]214[.]131` (sandbox VM interface).
    - OS/Microsoft domains: `mobile[.]events[.]data[.]microsoft[.]com`, `watson[.]events[.]data[.]microsoft[.]com`, `ctldl[.]windowsupdate[.]com`, `msedge[.]api[.]cdp[.]microsoft[.]com`, `clients[.]config[.]office[.]net`, `ecs[.]office[.]com`, `g[.]live[.]com`, `c[.]pki[.]goog`, plus reverse PTR lookups (`123[.]2[.]0[.]192[.]in-addr[.]arpa`, `255[.]214[.]168[.]192[.]in-addr[.]arpa`).

### Static Network Indicators `[Static Capability — Unexecuted in Sandbox]`
- **No Active C2 Beaconing:** None of Stages 1–4 import WinINet/WinHTTP/Winsock for C2 beaconing; the ransomware operates completely offline using its embedded RSA-2048 public key.
- **Stage 2 Unused Shellcode Downloader Helper (`04_decompiled/stage2.il:L69-L206`):**
  - Method `Zcg.Exploits.Local.EfsPotato::DownloadShellcode(string url)` implements an `HttpWebRequest` downloader (30,000 ms timeout) with hardcoded User-Agent `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36`. In this build, `Main()` never invokes `DownloadShellcode` and instead loads the embedded `ShellcodeData::B64` payload directly.
- **Stage 4 Ransom Note Recovery URLs (`04_decompiled/stage3_ascii_strings.txt:L644-L645`):**
  - Tor Payment / Decryption Portal: `hxxp://p57tis6pievlyxrc7vrbxeac3pviddeg643veub6ye47dca4jfispgad[.]onion/`
  - Utility Link (Tor Browser): `hxxps://www[.]torproject[.]org`
- **Stage 4 SMB / Network Share Enumeration (`04_decompiled/parse_stage3_mapped.py`, `04_decompiled/stage3_wide_strings.txt:L146`):**
  - Imports `MPR.dll` (`WNetOpenEnumW`, `WNetEnumResourceW`, `WNetCloseEnum`) and uses `\\?\UNC\` extended path prefixes to enumerate and encrypt accessible network shares.

---

## 5. Capabilities & Post-Exploitation

### Dynamically Observed in Sandbox
1. **Host Architecture Logging & Console Capture:** Stage 1 logs `os64=True proc64=True` and redirects all Stage 2 `Console.Out`/`Console.Error` output via custom `TextWriter` (`ZAbrVqquUA`) into `C:\Users\Public\system.txt` (`04_decompiled/stage1.il:L305-L499`, `02_sandbox_raw/procmon.csv:L140938-L687178`).
2. **AMSI Bypass & Reflective Stage 2 Execution:** Patches `amsi.dll!AmsiScanBuffer`, decrypts `encdat`, and reflectively invokes `EfsPotato20E.Main(new[] { "nopause" })` (`02_sandbox_raw/procmon.csv:L141127-L141431`).
3. **EfsPotato Local Privilege Escalation Attempt (`T1068`, `T1134.001`):**
   - Stage 2 verified the current process (`DESKTOP-1TEPMLJ\jude`) was not SYSTEM, confirmed `SeImpersonatePrivilege` via `AdjustTokenPrivileges`, and executed its 5-pipe MS-EFSR coercion rotation (`lsarpc`, `efsrpc`, `samr`, `lsass`, `netlogon`) (`04_decompiled/stage2.il:L996-L1417`).
   - Created 5 GUID-named server pipes (`\Device\NamedPipe\<GUID>\pipe\srvsvc`) and entered `FSCTL_PIPE_LISTEN` (`02_sandbox_raw/procmon.csv:L143252`, `L250427`, `L323792`, `L416061`, `L511743`), spawning background RPC threads calling `EfsrTiny::EfsRpcEncryptFileSrv("\\localhost/PIPE/<GUID>/\<GUID>\<GUID>")`.
   - All 5 attempts timed out after 3,000 ms and failed with `BAD NETWORK PATH` when opening `\\localhost\pipe\{lsarpc,efsrpc,samr,lsass,netlogon}` (`02_sandbox_raw/procmon.csv:L687261-L687271`), preventing token impersonation and leaving Stage 3/4 unexecuted.

### Unexecuted Static Capabilities `[Static Capability — Unexecuted in Sandbox]`
- **SYSTEM Token Impersonation & Cross-Process Injection (Stage 2):** Upon receiving a SYSTEM connection on the named pipe, calls `ImpersonateNamedPipeClient`, logs `[PRIVESC][OK] SYSTEM token obtained via <pipe> pipe impersonation`, and injects the 254,706-byte Stage 3 shellcode into `lsass`, `winlogon`, `LogonUI`, or `explorer` (or self-injects as a SYSTEM thread) (`04_decompiled/stage2.il:L1170-L1271`, `L470-L668`).
- **Host Profiling & Privilege Escalation Prep (Stage 4):** Queries OS version via `ntdll!RtlGetVersion` and architecture via `GetNativeSystemInfo`, formatting host banner `LBG1W64|win=%lu.%lu.%lu|arch=%s` (`04_decompiled/stage3_ascii_strings.txt:L626-L628`). Enables `SeDebugPrivilege`, `SeBackupPrivilege`, `SeRestorePrivilege`, `SeTakeOwnershipPrivilege`, `SeLoadDriverPrivilege`, and `SeSecurityPrivilege` (`04_decompiled/stage3_wide_strings.txt:L190-L195`).
- **Database, Backup & AV Process/Service Termination (Stage 4):**
  - Terminates 40+ database/application processes (`sqlservr`, `sqlagent`, `mysqld`, `mariadbd`, `postgres`, `mongod`, `redis-server`, `memcached`, `oracle`, `tnslsnr`, `db2sysc`, `fbserver`, `clickhouse`, `influxd`, `cockroach`, `cassandra`, `elasticsearch`, `couchdb`, `neo4j`, `percona-server`, `xtrabackup`, `mariabackup`, `tikv-server`, `scylla`, etc.) while safelisting core Windows processes (`System`, `csrss`, `wininit`, `winlogon`, `services`, `lsass`, `svchost`, `explorer`, etc.) (`04_decompiled/stage3_wide_strings.txt:L2-L105`).
  - Stops and deletes database/backup services via SCM (`OpenSCManagerW`, `EnumServicesStatusExW`, `ControlService`, `ChangeServiceConfigW`, `DeleteService`) matching `MySQL`, `MariaDB`, `Oracle`, `postgresql`, `MongoDB`, `Redis`, `Firebird`, `Sybase`, `Informix`, `ClickHouse`, `Elasticsearch`, `Cassandra`, `CouchDB`, `Neo4j`, `InfluxDB`, `Memcached`, `SDRSVC`, `wbengine`, `fhsvc`, `swprv`, `WSBExchange`, `Windows Backup`, `Shadow Copy`, `File History` (`04_decompiled/stage3_wide_strings.txt:L120-L143`).
  - Terminates and unloads Qihoo 360 AV processes, services, and minifilter drivers (see Box 2).
- **Shadow Copy & System Recovery Destruction (Stage 4):**
  - Executes (`04_decompiled/stage3_wide_strings.txt:L155-L165`):
    - `bcdedit.exe /set {default} recoveryenabled No`
    - `bcdedit.exe /set {current} recoveryenabled No`
    - `bcdedit.exe /set {default} bootstatuspolicy ignoreallfailures`
    - `reagentc.exe /disable`
    - `wbadmin.exe delete catalog -quiet`
    - `wbadmin.exe delete systemstatebackup -keepVersions:0`
    - `vssadmin.exe delete shadows /all /quiet`
    - `vssadmin.exe Resize ShadowStorage /For=%c: /On=%c: /MaxSize=1MB`
    - `wmic.exe shadowcopy delete /nointeractive`
    - `powershell.exe -NoProfile -WindowStyle Hidden -Command "Get-CimInstance Win32_ShadowCopy | ForEach-Object { Remove-CimInstance $_ }"`
  - Also targets `%c:\System Volume Information` and `%c:\Recovery`.
- **Hybrid File Encryption & Ransom Note Deployment (Stage 4):**
  - Enumerates local drives (`GetLogicalDrives`, `GetDriveTypeW`) and UNC network shares (`MPR.dll`), skipping `windows`, `programdata`, `appdata`, and already-encrypted `.lockbit` files (`04_decompiled/stage3_wide_strings.txt:L151-L154`).
  - Encrypts files in place with per-file **AES-256-GCM** using Windows CNG (`bcrypt.dll`: `BCryptEncrypt`, `ChainingModeGCM`, `BCryptGenRandom`) with a built-in software AES-256-GCM fallback (`IT_FORCE_SOFT_GCM`, self-test mode `--selftest` writing `C:\Users\Public\lbg1_selftest.txt`, `04_decompiled/stage3_ascii_strings.txt:L675-L684`).
  - Wraps keys using an embedded **2048-bit RSA public key** (`BCRYPT_RSAKEY_BLOB` `RSA1` at `RVA 0x24700`, exponent `0x010001` / `65537`, modulus SHA-256 `5b32a4a7cbde6788964b36cc331c47c0c71468909ee0507c1cf3fad1a1491bd3`), tags files with `LBG1` magic (`RVA 0x496E`), appends `.lockbit`, and drops `LOCKBIT-README.md` (including `C:\LOCKBIT-README.md`).
- **Absent Capabilities:** No keylogging, HVNC, browser credential theft, clipboard hijacking (`clipboard_hijacks: 0` in `sandbox_meta.json`), or dynamic C2 plugin loading were observed statically or dynamically.

---

## 6. Detection & MITRE ATT&CK

### MITRE ATT&CK Mapping
| Tactic | Technique ID | Official Technique Name | Execution Context & Evidence |
| :--- | :--- | :--- | :--- |
| Defense Evasion | `T1027.009` | Obfuscated Files or Information: Embedded Payloads | **Dynamic + Static:** Stage 1 embeds XOR-encrypted Stage 2 in `.NET` `encdat` resource (`stage1.il:L346-L426`); Stage 2 embeds Base64 SGN shellcode in `ShellcodeData::B64` (`stage2.il:L2878-L2913`) |
| Defense Evasion | `T1620` | Reflective Code Loading | **Dynamic + Static:** Stage 1 calls `Assembly.Load(byte[])` (`stage1.il:L443`); Stage 3 uses a 660-byte custom x64 reflective PE loader (`stage3_reflective_ldr.bin`) `[Static Capability — Unexecuted in Sandbox]` |
| Defense Evasion | `T1562.001` | Impair Defenses: Disable or Modify Tools | **Dynamic:** Stage 1 patches `amsi.dll!AmsiScanBuffer` (`procmon.csv:L141127`, `L141159`). **Static `[Unexecuted]`:** Stage 4 Defender WMI/registry exclusions + Qihoo 360 process/service/driver termination (`FilterUnload`, `NtUnloadDriver`) |
| Defense Evasion | `T1027` | Obfuscated Files or Information | **Dynamic + Static:** Stage 1 XOR byte-array obfuscation (`0xE0`/`0x7A`); Stage 3 SGN polymorphic backward XOR+ADD shellcode encoding `[Static Capability — Unexecuted in Sandbox]` |
| Privilege Escalation | `T1068` | Exploitation for Privilege Escalation | **Dynamic (Attempted):** Stage 2 EfsPotato abuses MS-EFSR (`EfsRpcEncryptFileSrv`) across `lsarpc`/`efsrpc`/`samr`/`lsass`/`netlogon` (`procmon.csv:L143252-L687271`) |
| Privilege Escalation | `T1134.001` | Access Token Manipulation: Token Impersonation/Theft | **Dynamic (Attempted) / Static `[Unexecuted]`:** Stage 2 enables `SeImpersonatePrivilege` and calls `ImpersonateNamedPipeClient` on coerced SYSTEM pipe client (`stage2.il:L996-L1271`) |
| Privilege Escalation / Defense Evasion | `T1055` | Process Injection | `[Static Capability — Unexecuted in Sandbox]` Stage 2 `OpenProcess` + `VirtualAllocEx(RWX)` + `WriteProcessMemory` + `CreateRemoteThread` into `lsass`/`winlogon`/`LogonUI`/`explorer` (`stage2.il:L288-L668`) |
| Defense Evasion | `T1070.001` | Indicator Removal: Clear Windows Event Logs | `[Static Capability — Unexecuted in Sandbox]` Stage 4 `ClearEventLogW` + `wevtutil.exe cl` across 15 logs + `wevtutil.exe el > C:\Users\Public\elst.txt` (`stage3_wide_strings.txt:L166-L189`) |
| Discovery | `T1082` | System Information Discovery | `[Static Capability — Unexecuted in Sandbox]` Stage 4 `RtlGetVersion` + `GetNativeSystemInfo` (`LBG1W64\|win=...`) (`stage3_ascii_strings.txt:L626-L628`) |
| Discovery | `T1135` | Network Share Discovery | `[Static Capability — Unexecuted in Sandbox]` Stage 4 `WNetOpenEnumW`/`WNetEnumResourceW` + `\\?\UNC\` enumeration (`parse_stage3_mapped.py`) |
| Impact | `T1489` | Service Stop | `[Static Capability — Unexecuted in Sandbox]` Stage 4 terminates database & backup processes/services (`ControlService`, `DeleteService`, `NtTerminateProcess`) (`stage3_wide_strings.txt:L52-L143`) |
| Impact | `T1490` | Inhibit System Recovery | `[Static Capability — Unexecuted in Sandbox]` Stage 4 `vssadmin`, `wmic shadowcopy`, PowerShell `Win32_ShadowCopy`, `wbadmin`, `bcdedit`, `reagentc` (`stage3_wide_strings.txt:L155-L165`) |
| Impact | `T1486` | Data Encrypted for Impact | `[Static Capability — Unexecuted in Sandbox]` Stage 4 AES-256-GCM + RSA-2048 `.lockbit` encryption + `LOCKBIT-README.md` ransom note (`stage3_ascii_strings.txt:L630-L684`) |

### Sigma / EDR Hunting Notes
- **Named Pipe Creation (Sysmon Event ID 17 / 18):** Alert on non-system or `.NET` / IIS (`w3wp.exe`) processes creating GUID-formatted named pipes matching `\<GUID>\pipe\srvsvc` (e.g., `\Device\NamedPipe\????????-????-????-????-????????????\pipe\srvsvc`) followed by `\\localhost\pipe\{lsarpc,efsrpc,samr,lsass,netlogon}` access.
- **Staging & Operational Log Artifacts (Sysmon Event ID 11):** Hunt for creation/modification of `C:\Users\Public\system.txt`, `C:\Users\Public\two`, `C:\Users\Public\elst.txt`, `C:\Users\Public\lbg1_selftest.txt`, `C:\LOCKBIT-README.md`, `*\it_dbg.txt`, or ASP.NET `Temporary ASP.NET Files\...\sys.txt`.
- **AMSI Memory Tampering & Reflective Injection (Sysmon Event ID 7 / 8 / 10):** Alert on `.NET` processes loading `amsi.dll` immediately followed by `VirtualProtect(PAGE_EXECUTE_READWRITE)` on `AmsiScanBuffer`, or elevated/SYSTEM processes opening `lsass.exe`/`winlogon.exe`/`LogonUI.exe` with `PROCESS_ALL_ACCESS` (`0x1F0FFF`) and calling `CreateRemoteThread`.
- **Recovery & Log Destruction Burst (Sysmon Event ID 1):** Correlate rapid execution of `vssadmin delete shadows`, `vssadmin Resize ShadowStorage /MaxSize=1MB`, `wbadmin delete catalog`, `bcdedit /set {default} recoveryenabled No`, `reagentc /disable`, and `wevtutil cl` / `wevtutil el > C:\Users\Public\elst.txt`.

### YARA Summary
- Rule file: `lbg1_efspotato_ransomware.yar` (3 modular family-level rules):
  1. `Win64_Loader_NetAmsiStub_LBG1` — detects the Stage 1 `.NET` AMSI-patching XOR resource loader (`01_static/90709248...exe`) using structural `.NET` + P/Invoke + operational stub log markers (without overfitting to randomized class names or per-build XOR keys).
  2. `Win64_Exploit_EfsPotato_ShellcodeLoader` — detects the unpacked Stage 2 weaponized EfsPotato LPE & injector (`04_decompiled/stage2_decrypted.bin` or memory dumps).
  3. `Win64_Ransomware_LBG1_LockBitThemed` — detects the unpacked Stage 4 `InternalTool2M` / `LBG1` AES-256-GCM ransomware payload (`04_decompiled/stage3_carved_pe.bin` or memory dumps).
