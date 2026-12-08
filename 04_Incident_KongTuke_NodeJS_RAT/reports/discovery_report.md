| Path / Resource | Type | Size | Priority | Reason |
|---|---|---|---|---|
| kongtuke/2026-09-11-forensic-analysis-files/2026-09-11-forensic-analysis-files/2026-09-11-registry-update.txt | text/plain | 780 | High | Registry export |
| kongtuke/2026-09-11-forensic-analysis-files/2026-09-11-forensic-analysis-files/AppData/Local/Temp/screenCapture/screenCapture_1.3.2.bat | text/plain | 14246 | Medium | Custom script in Temp directory |
| kongtuke/2026-09-11-forensic-analysis-files/2026-09-11-forensic-analysis-files/AppData/Local/Temp/screenCapture/screenCapture_1.3.2.exe | application/vnd.microsoft.portable-executable | 12800 | High | Small user-space executable in Temp |
| kongtuke/2026-09-11-forensic-analysis-files/2026-09-11-forensic-analysis-files/AppData/Local/node-v22.23.1-win-x64/reader copy.pdf | application/javascript | 80441 | High | Extension and MIME mismatch (.pdf detected as JS) |
| kongtuke/2026-09-11-forensic-analysis-files/2026-09-11-forensic-analysis-files/AppData/Local/node-v22.23.1-win-x64/reader.pdf | application/javascript | 80441 | High | Extension and MIME mismatch (.pdf detected as JS) |
| kongtuke/2026-09-11-forensic-analysis-files/2026-09-11-forensic-analysis-files/AppData/Local/node-v22.23.1-win-x64/corepack.cmd | text/plain | 218 | Low | Standard node helper script |
| kongtuke/2026-09-11-forensic-analysis-files/2026-09-11-forensic-analysis-files/AppData/Local/node-v22.23.1-win-x64/npx.cmd | text/plain | 538 | Low | Standard node helper script |
| kongtuke/2026-09-11-forensic-analysis-files/2026-09-11-forensic-analysis-files/AppData/Local/node-v22.23.1-win-x64/install_tools.bat | text/x-msdos-batch | 3094 | Low | Standard node helper batch |
| kongtuke/2026-09-11-forensic-analysis-files/2026-09-11-forensic-analysis-files/AppData/Local/node-v22.23.1-win-x64/npx.ps1 | text/plain | 1700 | Low | Standard node helper PowerShell |
| kongtuke/2026-09-11-forensic-analysis-files/2026-09-11-forensic-analysis-files/AppData/Local/node-v22.23.1-win-x64/npm.cmd | text/plain | 538 | Low | Standard node helper script |
| kongtuke/2026-09-11-forensic-analysis-files/2026-09-11-forensic-analysis-files/AppData/Local/node-v22.23.1-win-x64/npm.ps1 | text/plain | 1700 | Low | Standard node helper PowerShell |
| kongtuke/2026-09-11-forensic-analysis-files/2026-09-11-forensic-analysis-files/AppData/Local/node-v22.23.1-win-x64/node.exe | application/vnd.microsoft.portable-executable | 86989128 | Hash-Only | Massive runtime (>15MB) |
| kongtuke/2026-09-11-forensic-analysis-files/2026-09-11-forensic-analysis-files/AppData/Local/node-v22.23.1-win-x64/nodevars.bat | text/x-msdos-batch | 702 | Low | Standard node helper batch |
| kongtuke/2026-09-11-forensic-analysis-files/2026-09-11-forensic-analysis-files/AppData/Roaming/precache.db | application/octet-stream | 9 | Medium | Small config/data file in Roaming |
| kongtuke/2026-09-11-forensic-analysis-files/2026-09-11-forensic-analysis-files/AppData/Roaming/compatibility.ini | text/plain | 60 | Medium | Small config/text in Roaming |
| kongtuke/2026-09-11-forensic-analysis-files/2026-09-11-forensic-analysis-files/AppData/Roaming/TRegSvr.exe | application/vnd.microsoft.portable-executable | 1695816 | Hash-Only | Large utility (>1MB) |
| kongtuke/2026-09-11-forensic-analysis-files/2026-09-11-forensic-analysis-files/AppData/Roaming/vclimg370.bpl | application/vnd.microsoft.portable-executable | 20992 | High | Small BPL (possibly sideloaded) |
| kongtuke/2026-09-11-forensic-analysis-files/2026-09-11-forensic-analysis-files/AppData/Roaming/bat.txt | text/plain | 23 | Medium | Small text in Roaming |

**Recommended Next Triage Targets**  
/triage.md kongtuke/2026-09-11-forensic-analysis-files/2026-09-11-forensic-analysis-files/AppData/Local/node-v22.23.1-win-x64/reader.pdf  
/triage.md kongtuke/2026-09-11-forensic-analysis-files/2026-09-11-forensic-analysis-files/AppData/Local/node-v22.23.1-win-x64/reader copy.pdf  
/triage.md kongtuke/2026-09-11-forensic-analysis-files/2026-09-11-forensic-analysis-files/AppData/Local/Temp/screenCapture/screenCapture_1.3.2.exe  
/triage.md kongtuke/2026-09-11-forensic-analysis-files/2026-09-11-forensic-analysis-files/AppData/Roaming/vclimg370.bpl  
/triage.md kongtuke/2026-09-11-forensic-analysis-files/2026-09-11-forensic-analysis-files/2026-09-11-registry-update.txt