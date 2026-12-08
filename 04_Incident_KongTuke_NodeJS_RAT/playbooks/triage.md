# Single-File Malware Triage Workflow (`/triage.md`)

Statically analyze **one single target file** without executing it. Do not unpack archives or scan directories in this workflow—if the target is a container, archive, or bundle with inner files, stop and instruct the user to run `/discover.md <path>` first.

---

## Phase 1: Single-File Validation & Fingerprinting
1. Confirm the target path exists and points to a **single regular file**. If it is a directory or archive, stop and tell the user to run `/discover.md <path>` first.
2. Gather baseline metadata in one concise check:
   * File size (bytes)
   * `file` magic output (**always trust `file` magic over the filename extension**—note masquerading if they disagree)
   * Shannon entropy via `python3 -c 'import sys,math,collections; d=open(sys.argv[1],"rb").read(); c=collections.Counter(d); n=len(d); print(f"{-sum((v/n)*math.log2(v/n) for v in c.values()):.4f}" if n else "0.0000")' "<file>"` (never guess or report `0.0000` on non-empty, varied files)
   * `MD5`, `SHA1`, and `SHA256`
3. Lock in **one** routing track:
   * **Track A (`pyghidra-mcp`):** Native PE32/PE32+, ELF, or Mach-O binary without .NET CLR metadata.
   * **Track B (`monodis`):** .NET / Mono managed assembly.
   * **Track C (Static Inspection):** Scripts (`.ps1`, `.js`, `.jse`, `.vbs`, `.vbe`, `.bat`, `.cmd`, `.hta`, `.py`, `.sh`), masqueraded scripts, HTML lures, documents, or config/registry/log files.

---

## Phase 2: Track-Specific Static Analysis
* **Track A (`pyghidra-mcp`):**
  * Inspect imports/exports, notable strings, and non-library functions.
  * Decompile only up to the **top 5 highest-signal functions** related to injection, dynamic API resolution, network/C2, persistence, cryptography, or anti-analysis.
  * **XREF-First Priority & Masquerade Check:** Never spend all 5 decompilation slots on boilerplate exports (`DllRegisterServer`, `DllMain`, TLS stubs) alone. Always trace XREFs from networking (`WinHTTP`/`WinInet`/`ws2_32`), crypto (`bcrypt`/`Crypt*`), or memory-execution (`VirtualAlloc`/`VirtualProtect`/`CreateThread`) APIs first, and flag any mismatch between `VS_VERSION_INFO` metadata and compiler tags (e.g., Embarcadero/Microsoft metadata inside a MinGW/GCC binary).
  * **Small-Loader Benign Guard:** For native PE/DLL/BPL files (`< 500 KB`) in `AppData` or `Temp`, never assign a `Benign` verdict based solely on exports or stubs when network (`WinHTTP`/`WinInet`/`ws2_32`), crypto/encoding (`bcrypt`/`Crypt*`/XOR tables), or memory-execution (`VirtualAlloc`/`VirtualProtect`/`VirtualQuery`/`CreateThread`) indicators are present—mark `Suspicious` or `Malicious` unless clearly verified as benign.
* **Track B (`monodis`):**
  * Run `monodis --assembly`, `--typeref`, `--method`, and `--strings` (and IL dump to `/tmp` if needed).
  * Focus on custom classes/methods rather than standard `System.*` / `Microsoft.*` framework types, and note embedded resources, `Assembly.Load`, `DllImport`, `Process.Start`, or encoded blobs.
* **Track C (Static Inspection):**
* **Small Text/Log Guard:** For text, config, or log files under 1 KB, quote the exact contents verbatim in Key Findings before assigning a verdict. If a small file in `AppData` or `Temp` looks like a status log, marker, or drop artifact, run `ls -1` on its immediate folder (filenames only—never grep sibling files) to check for related executables or DLLs/BPLs.
  * **Token Guard:** Never read entire raw files over 15 KB into context or search parent directories—use targeted `head`/`tail`/`strings`/`grep` on the single target file only.
 * **Local JS Deobfuscation:** If a JavaScript file is single-line/minified or contains `_0x` / `\x` / string-array obfuscation, copy it to `/tmp/<name>.js` and run `npx webcrack` locally to produce `/tmp/<name>_clean.js` (never read the raw minified file into context). Immediately run targeted `grep -Eo` passes against `/tmp/<name>_clean.js` to extract concrete URLs, domains, IPv4 addresses, registry keys, file paths, and execution commands (`reg`, `powershell`, `cmd`, `rundll32`, `fetch`) before summarizing findings.

---

## Phase 3: Accuracy, Noise Suppression & Defanging
* **Strip boilerplate:** Omit compiler/runtime startup stubs (`__scrt_*`, `_start`, `__libc_start_main`) and routine standard-library calls unless tied to evasion, injection, persistence, or C2.
* **Evidence over speculation:** State concrete observed behaviors (e.g., exact `reg add` keys, PowerShell commands, `fetch()` URLs, `writeFile`/`rundll32` calls). Never hedge with "likely" when proof exists in the code, and never guess delivery vectors (like phishing) without supporting evidence.
* **Defang network IOCs only (everywhere):** Defang **all** malicious network indicators—URLs (`hxxp[:]//`, `hxxps[:]//`), domains (`example[.]com`), IPs (`1[.]2[.]3[.]4`), and emails (`user[@]domain[.]com`)—across **every section** of the report, including Key Findings. **Never** defang host-based artifacts such as Windows registry keys (`HKCU\Software\...`, no `[\\]`), file paths, hashes, or legitimate OS binaries (`cmd.exe`, `powershell.exe`, `rundll32.exe`).
* **Complete IOC capture (zero placeholders):** Every extracted IPv4/IPv6 address, domain, URL, persistence registry key, and sample hash must appear in the IOC table. Never fabricate placeholder indicators (e.g., `[dynamic-obfuscated-domain]`); if no concrete indicators exist after decoding/XREF checks, state `None observed.`

---
* **Finding-to-MITRE Parity:** Every distinct malicious behavior confirmed in Key Findings (e.g., file-type masquerading, script execution, obfuscation, persistence, C2) must have a matching row in the `MITRE ATT&CK Mapping` table.

## Phase 4: Standardized Triage Report
* **MITRE ATT&CK Rules:** Use only current MITRE ATT&CK techniques and sub-techniques matching directly observed code behavior. Never use deprecated IDs (e.g., use `T1059.001` instead of retired `T1086`), never confuse `rundll32` proxy execution (`T1218.011`) with Process Injection (`T1055`), and use current names (e.g., `T1105` *Ingress Tool Transfer*).

Save the report strictly in `./reports/<filename>_triage_report.md` at the workspace root (create `./reports/` if needed; **never** save reports inside forensic evidence directories) and output it using this structure:

```markdown
## Triage Report: `<filename>`

* **Verdict:** Benign | Suspicious | Malicious
* **Confidence:** High | Medium | Low
* **Routing Track:** Track A (`pyghidra-mcp`) | Track B (`monodis`) | Track C (Static Inspection)
* **File Type & Size:** `<magic>` (`<bytes>` bytes) | **Entropy:** `<value>`
* **SHA256:** `<sha256>`
* **MD5:** `<md5>`

### Key Findings
* Concise, concrete technical findings backed strictly by observed code/artifacts (all network indicators defanged).

### IOCs (Defanged)
| Type | Indicator | Context |
| :--- | :--- | :--- |
| `<IPv4/Domain/URL/Registry Key/Path/Hash>` | `<defanged_value>` | `<where observed>` |

*(If none, write: `None observed.`)*

### MITRE ATT&CK Mapping
| Technique ID | Technique Name | Evidence |
| :--- | :--- | :--- |
| `TXXXX.XXX` | `<current_name>` | `<exact supporting behavior>` |

*(If Benign, write: `Not applicable — benign baseline sample.`)*

### Recommended Next Step
* One concrete next action grounded in actual findings.