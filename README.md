# Cybersecurity Investigation Portfolio

End-to-end SOC threat investigations, PCAP network forensics, malware static analysis, and incident response reports mapped to MITRE ATT&CK and the NIST IR Lifecycle.

## Automated Malware Triage Pipeline (v2.1)
High-volume automated triage runs, validated YARA rules, and deterministic verification gate reports (**WARDENStealer**, **Remcos v5**, **MythStealer**, and ongoing batches) are tracked in a dedicated repository: **[automated-malware-triage](https://github.com/ibekwejude-alt/automated-malware-triage)**.

## Threat Investigations & Incident Response

| Investigation | Primary Tools | MITRE ATT&CK / Framework | Summary | Report |
| :--- | :--- | :--- | :--- | :--- |
| **FormBook Info-Stealer — C2 & Exfiltration Analysis** | Wireshark, tshark, REMnux | `T1071.001` • `T1041` • `T1568` • `T1001` | Investigated an active FormBook infection on `DESKTOP-5NLV63K` (`172.16.8.49`); attributed the victim via Kerberos and UTF-16LE `strings`, isolated the active C2 (`38.182.168[.]246`) from 14 decoy domains using `tshark` HTTP response-code analysis, and verified zero lateral spread. | [View Report →](./01_Incident_FirstToLast_FormBook/README.md) |
| **NetSupport RAT — PCAP Forensics & Static Analysis** | Wireshark, REMnux | `T1059.001` • `T1059.006` • `T1027.003` • `T1036.008` • `T1219` • `T1571` | Traced an 18-second NetSupport RAT infection on `DESKTOP-5OMVI3L` via PCAP analysis; carved HTTP payloads (`stage1.ps1`, `5555.mp4`) and decoded `worker.py` to uncover MP4 `uuid`-box steganography and cleartext HTTP C2 over `TCP/443`. | [View Report →](./02_Incident_TheLuckyTurkey_NetSupport_RAT/) |
| **Incident CoCanDa: Spear-Phishing & Payload Analysis** | Static & Forensic Triage | NIST IR Lifecycle | End-to-end forensic investigation, indicator extraction, and executive remediation reporting. | [View Report →](./03_Incident_CoCanDa/) |
| **KongTuke Node.js RAT — Multi-Track Static Triage** | pyghidra-mcp, webcrack, monodis, Cline | `T1547.001` • `T1036.005` • `T1059.007` • `T1071.001` • `T1218.011` • `T1106` | Triaged a staged user-space intrusion using custom Cline playbooks; linked `HKCU\...\Run` persistence (`node.exe` + masqueraded JS RAT `reader.pdf`) to 12 C2 indicators and `rundll32.exe` staging, flagged a suspicious x64 loader (`vclimg370.bpl` / `SUOMI_AGENT`), and cleared a benign `.NET` screen-capture utility (`screenCapture_1.3.2.exe`). | [View Report →](./04_Incident_KongTuke_NodeJS_RAT) |
| **ACRStealer V2 — Automated Hybrid Triage Pipeline (v2.0)** | FLARE-VM, VMware `vmrun`, ProcMon, FakeNet-NG, Python, Cline, YARA | `T1574.002` • `T1027.001` • `T1027.002` • `T1059.001` • `T1059.003` • `T1047` | Evolved the static KongTuke Cline workflow into an automated Tier 1 hybrid sandbox pipeline (`vmrun.exe` snapshot reverts + 75s ProcMon/FakeNet-NG capture + 6-box log parser); validated live on an ACRStealer V2 sideloading pair (`Setup.exe` + 793.8 MB packed `python37.dll`, `.rsrc` entropy `7.771/8.0`), catching an `AppData\Roaming\npm\automatically.dll` drop and gating AI reporting behind local `yara` verification (`exit code 0`). | [View Report](./acrstealer-v2-automated-triage/README.md) |
