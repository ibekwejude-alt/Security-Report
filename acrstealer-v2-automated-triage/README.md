# ACRStealer V2 — Automated Hybrid Malware Triage Pipeline (Version 2.0)

## Overview: Evolution from Version 1.0 (KongTuke Node.js RAT) to Version 2.0
In **Version 1.0** (*[[KongTuke Node.js RAT — Multi-Track Static Triage](../path-to-kongtuke-report](https://github.com/ibekwejude-alt/Security-Report/tree/main/04_Incident_KongTuke_NodeJS_RAT))*), I built a static-first AI triage workflow using `pyghidra-mcp`, `webcrack`, `monodis`, and custom **Cline** playbooks to analyze a staged user-space intrusion (`node.exe`, `reader.pdf`, `vclimg370.bpl`) and separate malicious loaders from benign utilities.

While effective for multi-track static analysis, validating runtime drops and network indicators required a repeatable dynamic layer. **Version 2.0** upgrades that Cline playbook workflow into an **automated Tier 1 hybrid (static + dynamic) triage pipeline** spanning a **Windows Host Orchestrator**, an isolated **FLARE-VM Sandbox**, and a **Kali Linux Analysis Workstation**:

| Workflow Stage | Version 1.0 (`KongTuke Node.js RAT`) | Version 2.0 (`ACRStealer V2` Automated Pipeline) |
| :--- | :--- | :--- |
| **Analysis Scope** | Multi-track static triage (`pyghidra-mcp`, `webcrack`, `monodis`) | **Hybrid Static + Dynamic** (PE/entropy profiling + live 75s execution telemetry) |
| **Sandbox Lifecycle** | Static-only (no automated detonation) | **Automated `vmrun.exe` orchestration** (reverts FLARE-VM to `CLEAN_ARMED_MASTER` before & after every run) |
| **Dynamic Capture** | N/A | Automated **ProcMon** (`.pml` -> `.csv`) + **FakeNet-NG** (`.pcap` & DNS capture) |
| **Log Normalization** | Direct static tool output fed to Cline | Automated **6-Box Intelligence Parser (`collect_intel.py`)** compressing raw telemetry (`38 MB` CSV + PCAP) into `summary.txt` |
| **AI Guardrails & Detection** | Custom Cline static triage playbooks | Guardrailed Cline agent (`.clinerules`) locked behind a **mandatory local `yara` verification gate** (`exit code 0` before `Verified?: Yes`) |
