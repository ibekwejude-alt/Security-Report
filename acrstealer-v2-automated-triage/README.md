# ACRStealer V2 — Automated Hybrid Malware Triage Pipeline (Version 2.0)

## Overview: Evolution from Version 1.0 (KongTuke Node.js RAT) to Version 2.0
In **Version 1.0** (*[KongTuke Node.js RAT — Multi-Track Static Triage](https://github.com/ibekwejude-alt/Security-Report/tree/main/04_Incident_KongTuke_NodeJS_RAT)*), I built a static-first AI triage workflow using `pyghidra-mcp`, `webcrack`, `monodis`, and custom **Cline** playbooks to analyze a staged user-space intrusion (`node.exe`, `reader.pdf`, `vclimg370.bpl`) and separate malicious loaders from benign utilities.

While effective for multi-track static analysis, validating runtime drops and network indicators required a repeatable dynamic layer. **Version 2.0** upgrades that Cline playbook workflow into an **automated Tier 1 hybrid (static + dynamic) triage pipeline** spanning a **Windows Host Orchestrator**, an isolated **FLARE-VM Sandbox**, and a **Kali Linux Analysis Workstation**:

| Workflow Stage | Version 1.0 (`KongTuke Node.js RAT`) | Version 2.0 (`ACRStealer V2` Automated Pipeline) |
| :--- | :--- | :--- |
| **Analysis Scope** | Multi-track static triage (`pyghidra-mcp`, `webcrack`, `monodis`) | **Hybrid Static + Dynamic** (PE/entropy profiling + live 75s execution telemetry) |
| **Sandbox Lifecycle** | Static-only (no automated detonation) | **Automated `vmrun.exe` orchestration** (reverts FLARE-VM to `CLEAN_ARMED_MASTER` before & after every run) |
| **Dynamic Capture** | N/A | Automated **ProcMon** (`.pml` -> `.csv`) + **FakeNet-NG** (`.pcap` & DNS capture) |
| **Log Normalization** | Direct static tool output fed to Cline | Automated **6-Box Intelligence Parser (`collect_intel.py`)** compressing raw telemetry (`38 MB` CSV + PCAP) into `summary.txt` |
| **AI Guardrails & Detection** | Custom Cline static triage playbooks | Guardrailed Cline agent (`.clinerules`) locked behind a **mandatory local `yara` verification gate** (`exit code 0` before `Verified?: Yes`) |

---

## Architecture

```text
[Kali Workstation]                  [VM_Exchange Bridge]             [Windows Host + FLARE-VM]
 stage_sample.sh  ──(payload)─────► active_sample/   ──(vmrun.exe)─► Revert to CLEAN_ARMED_MASTER
                                                                     Detonate under ProcMon + FakeNet-NG (75s)
 finish_parse.sh  ◄─(CSV + PCAPs)── outbox/<case>/   ◄──(export)───  Auto-revert VM to clean snapshot
        │
        ▼
 collect_intel.py ──► 6-Box summary.txt ──► Cline AI (.clinerules) ──► scorecard.md + Verified .yar
```

> **Pipeline Source Note:** To protect proprietary triage guardrails and detection workflows, the underlying orchestration scripts (`vmrun.exe` host controller, FLARE-VM detonation script, 6-Box telemetry parser, and `.clinerules` agent policy) are maintained in a private repository. This page documents the architecture, engineering tradeoffs, and verified live outputs.

---

## Engineering Challenges Solved

1. **Preventing LLM Context Overload (Telemetry Compression):**
   A 75-second live detonation under Process Monitor and FakeNet-NG produced `38 MB` of raw `procmon.csv` events alongside packet captures. Passing raw sandbox telemetry to an AI model degrades signal quality and inflates token costs. Writing a custom Python pre-processor (`collect_intel.py`) stripped baseline Windows OS noise and compressed all static PE metadata, process trees, DNS resolutions, and filesystem writes into a compact 6-Box intelligence summary before the AI touched it.
2. **Eliminating AI Hallucinations with Deterministic Execution Gates:**
   Standard LLM malware summaries frequently invent nonexistent indicators or broken YARA syntax. Version 2.0 enforces a strict `.clinerules` Stop Gate: the AI agent is prohibited from marking `Verified?: Yes` until it compiles and runs `yara` locally against `01_static/`, proving `exit code 0` with confirmed hits on the real binaries.
3. **Handling Sandbox-Stalling File Bloat (`793.8 MB` DLL):**
   The staged `python37.dll` payload was bloated to `793,827,700` bytes with a packed/encrypted `.rsrc` section (`7.771 / 8.0` entropy)—a common tactic designed to choke automated sandboxes. Automating snapshot reverts (`CLEAN_ARMED_MASTER`) before and after detonation ensured clean state isolation while cleanly separating **Tier 1** rapid containment (catching the `automatically.dll` drop and blocking hashes/YARA) from **Tier 2** static unpacking.

---

## Proof of Execution

### 1. Zero-Touch Sandbox Orchestration & Auto-Revert
Automated 4-stage `vmrun.exe` lifecycle: snapshot revert -> FLARE-VM boot -> 75s ProcMon/FakeNet-NG capture -> clean snapshot restore.

![Automated Sandbox Orchestration](./assets/v2_orchestrator_run.png)

### 2. Guardrailed AI Verification Gate (`yara exit code 0`)
Cline diff showing Box 6 transitioning from `Awaiting detection rule verification` to `Verified?: Yes` only after confirmed local YARA hits against `Setup.exe` and `python37.dll`.

![Verified YARA Gate Diff](./assets/v2_yara_verification_gate.png)

---

## Live Pipeline Validation: ACRStealer V2 (`case_acrstealer_auto`)
* **Date:** `2026-12-13`
* **Sandbox Telemetry Captured:** `38 MB` `procmon.csv` + `47 KB` `packets_20261213_232149.pcap` (`75s` automated capture)

### Box 1: Identity & Static Profile
Two PE executables were staged in `01_static/`, forming a classic DLL-sideloading pair:

| Artifact | SHA-256 | Size (Bytes) | Sections | Key Entropy Finding |
| :--- | :--- | :--- | :--- | :--- |
| `Setup.exe` | `8c1b9b8e72264e27253a7cc14d6f9a560a127ebd9f8bcec81faba94710c19a47` | `96,272` | 6 (`.text`, `.rdata`, `.data`, `.gfids`, `.rsrc`, `.reloc`) | Normal section entropy (`0.174` – `6.180 / 8.0`) |
| `python37.dll` | `39d02792c2b3ca301bfc4e3fb0914303d627ee02c38fc78a6dd4899b8ae7d366` | `793,827,700` | 5 (`.text`, `.rdata`, `.data`, `.rsrc`, `.reloc`) | **`.rsrc = 7.771 / 8.0` (`[PACKED/ENCRYPTED]`)** |

### Box 2: Execution & Evasion
* **Status:** Process spawning observed (`cmd.exe` / `powershell.exe` / `wmiprvse.exe` activity)
* **Observed Spawns:**
  * `Setup.exe` executed via Parent PID
  * `cmd.exe` and `powershell.exe` invoked (creation/termination)
  * `wmiprvse.exe` launched (`embedding`)
  * `OneDrive.Sync.Service.exe` (`silent config`)
* **Evasion Notes:** No explicit anti-VM checks or sleep calls observed during the capture window; however, the `~793.8 MB` file bloating on `python37.dll` acts as a practical sandbox-stalling technique.

### Box 3: Persistence
* **Status:** `NOT OBSERVED`
* **Findings:** No malicious registry Run keys, startup entries, scheduled tasks, or rogue services were recorded during the 75-second execution window.

### Box 4: Network / Command & Control (C2)
* **Status:** DNS activity observed (benign OS background traffic only)
* **Resolved Domains (Defanged):**
  * `ecs[.]office[.]com`
  * `g[.]live[.]com`
* **Notes:** No plaintext URLs, covert channels, or external C2 callbacks fired within the 75-second Tier 1 window.

### Box 5: Objective & Filesystem Artifacts
* **Status:** Suspicious file creation and writes observed
* **Key Proof:**
  * `Setup.exe` (`CreateFile`): `C:\Users\<USER>\AppData\Roaming\npm\automatically.dll`
  * `System` (`WriteFile`): `C:\Users\<USER>\AppData\Roaming\Microsoft`
  * `System` (`WriteFile`): `C:\Users\<USER>\AppData\Roaming\Microsoft\Internet Explorer\Quick Launch`

### Box 6: Defense & Verified YARA Detection
* **Verification Gate:** `Verified?: Yes` (`yara` exit code `0`, zero syntax errors)
* **Confirmed Local Matches:**
  * `case_acrstealer_auto_setup_exe` -> `./case_acrstealer_auto/01_static/Setup.exe`
  * `case_acrstealer_auto_python37dll_packed` -> `./case_acrstealer_auto/01_static/python37.dll`

```yara
import "hash"

rule case_acrstealer_auto_setup_exe {
    meta:
        author = "KingJude"
        date = "2026-12-13"
        description = "Detect Setup.exe loader from case_acrstealer_auto based on static PE evidence"
        sha256 = "8c1b9b8e72264e27253a7cc14d6f9a560a127ebd9f8bcec81faba94710c19a47"
    condition:
        uint16(0) == 0x5A4D and filesize == 96272 and
        hash.sha256(0, filesize) == "8c1b9b8e72264e27253a7cc14d6f9a560a127ebd9f8bcec81faba94710c19a47"
}

rule case_acrstealer_auto_python37dll_packed {
    meta:
        author = "KingJude"
        date = "2026-12-13"
        description = "Detect packed python37.dll from case_acrstealer_auto based on static PE and entropy evidence"
        sha256 = "39d02792c2b3ca301bfc4e3fb0914303d627ee02c38fc78a6dd4899b8ae7d366"
    condition:
        uint16(0) == 0x5A4D and filesize == 793827700 and
        hash.sha256(0, filesize) == "39d02792c2b3ca301bfc4e3fb0914303d627ee02c38fc78a6dd4899b8ae7d366"
}
```

---

## Tier 1 Triage Verdict & Escalation
* **Verdict:** **Malicious (DLL-Sideloading Loader / Dropper)** — `Setup.exe` drops `AppData\Roaming\npm\automatically.dll` alongside a bloated `793.8 MB` packed DLL (`python37.dll`, `.rsrc` entropy `7.771 / 8.0`).
* **Immediate Containment:** Deploy verified YARA signatures and block both SHA-256 hashes at EDR/mail gateways.
* **Escalation Decision:** **Escalate to Tier 2 (Reverse Engineering)** for static `.rsrc` unpacking of `python37.dll` and extended dynamic detonation to extract stage-2 C2 configuration.

---

## v2.0 Limitations & Roadmap to Version 3.0
* **Moving Beyond Hash-Based YARA:** In v2.0, the AI defaulted to exact `filesize` + `hash.sha256` rules for guaranteed zero-false-positive Tier 1 blocking. In v3.0, `.clinerules` will enforce resilient **PE structural/entropy (`pe` + `math`) and unique byte/string signatures** so rules catch recompiled variants.
* **Defeating Delayed Execution:** Adding multi-file launcher support (`.ps1`, `.vbs`, `.js`, `.lnk`) and automated OS clock fast-forwarding inside FLARE-VM to trigger date-gated logic bombs and future scheduled tasks.
* **Automated Tier 2 Handoff & SIEM Ingestion:** Auto-routing packed binaries (`entropy > 7.0`) to a dedicated **REMnux** VM (`capa`/`floss`) and pushing parsed JSON telemetry straight into **Splunk** for automated alert generation.
