## Triage Report: `2026-09-11-registry-update.txt`

* **Verdict:** Suspicious
* **Confidence:** High
* **Routing Track:** Track C (Static Inspection)
* **File Type & Size:** Unicode text, UTF-16, little-endian text, with CRLF line terminators (780 bytes) | **Entropy:** 3.5742
* **SHA256:** 3e4b6640ab9764120fd393d547a3d50b2c9bff34d65268d76b88ae9ec1858286
* **MD5:** 42decdc2b8f6e11e1ae703f813130792

### Key Findings
* Exact content verbatim (<1 KB per triage workflow):

```
Key Name:          HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run
Class Name:        <NO CLASS>
Last Write Time:   9/11/2026 - 8:07 PM
Value 0
  Name:            Microsoft
  Type:            REG_SZ
  Data:            "C:\Users\[info removed]\AppData\Local\node-v22.23.1-win-x64\node.exe" "C:\Users\[info removed]\AppData\Local\node-v22.23.1-win-x64\reader.pdf"
```

* Registry autorun entry observed: HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Microsoft launches node.exe with reader.pdf from user AppData, indicating persistence via registry run key.

### IOCs (Defanged)
| Type | Indicator | Context |
| :--- | :--- | :--- |
| Registry Key | HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Microsoft                | Registry export (autorun)     |
| Path         | C:\Users\[info removed]\AppData\Local\node-v22.23.1-win-x64\node.exe        | Registry value Data           |
| Path         | C:\Users\[info removed]\AppData\Local\node-v22.23.1-win-x64\reader.pdf      | Registry value Data           |
| Hash         | 3e4b6640ab9764120fd393d547a3d50b2c9bff34d65268d76b88ae9ec1858286           | Export file (`registry-update.txt`) |
| Hash         | 42decdc2b8f6e11e1ae703f813130792                                           | Export file (`registry-update.txt`) |

### MITRE ATT&CK Mapping
| Technique ID  | Technique Name | Evidence |
| :--- | :---   | :---    |
| T1547.001     | Registry Run Key / Startup Folder | Registry autorun entry for node.exe in HKCU\Software\Microsoft\Windows\CurrentVersion\Run |

### Recommended Next Step
* Collect and analyze the referenced node.exe and reader.pdf files in AppData to determine their purpose and potential malicious behavior.