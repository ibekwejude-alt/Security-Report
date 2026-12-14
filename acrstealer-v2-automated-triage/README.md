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
